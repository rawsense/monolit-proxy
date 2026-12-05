package http3

import (
	"bytes"
	"fmt"
	"log/slog"
	"net/http"
	"net/textproto"
	"strconv"
	"strings"
	"time"

	"github.com/apernet/quic-go"
	"github.com/apernet/quic-go/http3/qlog"
	"github.com/quic-go/qpack"

	"golang.org/x/net/http/httpguts"
	"golang.org/x/net/http2/hpack"
)

// The HTTPStreamer allows taking over a HTTP/3 stream. The interface is implemented by the http.ResponseWriter.
// When a stream is taken over, it's the caller's responsibility to close the stream.
type HTTPStreamer interface {
	HTTPStream() *Stream
}

const maxSmallResponseSize = 4096

type responseWriter struct {
	str *Stream

	conn     *rawConn
	header   http.Header
	trailers map[string]struct{}
	buf      []byte
	status   int // status code passed to WriteHeader

	// for responses smaller than maxSmallResponseSize, we buffer calls to Write,
	// and automatically add the Content-Length header
	smallResponseBuf []byte

	contentLen     int64 // if handler set valid Content-Length header
	numWritten     int64 // bytes written
	headerComplete bool  // set once WriteHeader is called with a status code >= 200
	headerWritten  bool  // set once the response header has been serialized to the stream
	isHead         bool
	trailerWritten bool // set once the response trailers has been serialized to the stream

	hijacked   bool // set on HTTPStream is called
	finished   bool // monolit: конец потока уже ушёл вместе с последним куском
	dataFramed bool // monolit: заголовок кадра данных на всё тело уже ушёл

	logger *slog.Logger
}

var (
	_ http.ResponseWriter = &responseWriter{}
	_ http.Flusher        = &responseWriter{}
	_ Settingser          = &responseWriter{}
	_ HTTPStreamer        = &responseWriter{}
	// make sure that we implement (some of the) methods used by the http.ResponseController
	_ interface {
		SetReadDeadline(time.Time) error
		SetWriteDeadline(time.Time) error
		Flush()
		FlushError() error
	} = &responseWriter{}
)

func newResponseWriter(str *Stream, conn *rawConn, isHead bool, logger *slog.Logger) *responseWriter {
	return &responseWriter{
		str:    str,
		conn:   conn,
		header: http.Header{},
		buf:    make([]byte, frameHeaderLen),
		isHead: isHead,
		logger: logger,
	}
}

func (w *responseWriter) Header() http.Header {
	return w.header
}

func (w *responseWriter) WriteHeader(status int) {
	if w.headerComplete {
		return
	}

	// http status must be 3 digits
	if status < 100 || status > 999 {
		panic(fmt.Sprintf("invalid WriteHeader code %v", status))
	}
	w.status = status

	// immediately write 1xx headers
	if status < 200 {
		w.writeHeader(status)
		return
	}

	// We're done with headers once we write a status >= 200.
	w.headerComplete = true
	// Add Date header.
	// This is what the standard library does.
	// Can be disabled by setting the Date header to nil.
	if _, ok := w.header["Date"]; !ok {
		w.header.Set("Date", time.Now().UTC().Format(http.TimeFormat))
	}
	// Content-Length checking
	// use ParseUint instead of ParseInt, as negative values are invalid
	if clen := w.header.Get("Content-Length"); clen != "" {
		if cl, err := strconv.ParseUint(clen, 10, 63); err == nil {
			w.contentLen = int64(cl)
		} else {
			// emit a warning for malformed Content-Length and remove it
			logger := w.logger
			if logger == nil {
				logger = slog.Default()
			}
			logger.Error("Malformed Content-Length", "value", clen)
			w.header.Del("Content-Length")
		}
	}
}

func (w *responseWriter) sniffContentType(p []byte) {
	// If no content type, apply sniffing algorithm to body.
	// We can't use `w.header.Get` here since if the Content-Type was set to nil, we shouldn't do sniffing.
	_, haveType := w.header["Content-Type"]

	// If the Content-Encoding was set and is non-blank, we shouldn't sniff the body.
	hasCE := w.header.Get("Content-Encoding") != ""
	if !hasCE && !haveType && len(p) > 0 {
		w.header.Set("Content-Type", http.DetectContentType(p))
	}
}

func (w *responseWriter) Write(p []byte) (int, error) {
	bodyAllowed := bodyAllowedForStatus(w.status)
	if !w.headerComplete {
		w.sniffContentType(p)
		w.WriteHeader(http.StatusOK)
		bodyAllowed = true
	}
	if !bodyAllowed {
		return 0, http.ErrBodyNotAllowed
	}

	w.numWritten += int64(len(p))
	if w.contentLen != 0 && w.numWritten > w.contentLen {
		return 0, http.ErrContentLength
	}

	if w.isHead {
		return len(p), nil
	}

	if !w.headerWritten {
		// Buffer small responses.
		// This allows us to automatically set the Content-Length field.
		if len(w.smallResponseBuf)+len(p) < maxSmallResponseSize {
			w.smallResponseBuf = append(w.smallResponseBuf, p...)
			return len(p), nil
		}
	}
	// monolit: тело известной длины дописано — конец потока уходит с этим же куском
	return w.doWrite(p, w.contentLen != 0 && w.numWritten == w.contentLen && !w.hasTrailers())
}

// WriteLast (monolit): последний кусок тела, когда длина заранее неизвестна, а пишущий знает, что дальше ничего нет
func (w *responseWriter) WriteLast(p []byte) (int, error) {
	if w.finished || w.isHead || !w.headerComplete || w.hasTrailers() || !bodyAllowedForStatus(w.status) {
		return w.Write(p)
	}
	w.numWritten += int64(len(p))
	if w.contentLen != 0 && w.numWritten > w.contentLen {
		return 0, http.ErrContentLength
	}
	return w.doWrite(p, true)
}

func (w *responseWriter) hasTrailers() bool {
	if len(w.trailers) > 0 {
		return true
	}
	if _, ok := w.header["Trailer"]; ok {
		return true
	}
	for k := range w.header {
		if strings.HasPrefix(k, http.TrailerPrefix) {
			return true
		}
	}
	return false
}

// finish (monolit): обработчик вернулся. Всё, что ещё не ушло, уходит вместе с концом потока
func (w *responseWriter) finish() {
	if w.finished {
		return
	}
	if !w.headerComplete {
		w.WriteHeader(http.StatusOK)
	}
	if w.dataFramed && w.numWritten < w.contentLen { // тело оборвалось раньше объявленной длины: кадр не закрыть, поток рвём
		w.finished = true
		w.str.datagramStream.CancelWrite(quic.StreamErrorCode(ErrCodeInternalError))
		return
	}
	if _, err := w.doWrite(nil, !w.hasTrailers()); err != nil && w.logger != nil {
		w.logger.Debug("could not flush to stream", "error", err)
	}
}

// doWrite (monolit): заголовки, заголовок кадра данных и сами данные идут в поток одной записью. Отдельными записями
// они расходились по отдельным пакетам: короткий пакет с заголовками перед телом, пакет из трёх байт перед каждым
// куском, пустой пакет с концом потока. nginx так не шлёт
func (w *responseWriter) doWrite(p []byte, last bool) (int, error) {
	if w.finished {
		if len(p) > 0 {
			return 0, http.ErrContentLength
		}
		return 0, nil
	}
	var out []byte
	if !w.headerWritten {
		w.sniffContentType(w.smallResponseBuf)
		hdr, err := w.headerBytes(w.status)
		if err != nil {
			return 0, maybeReplaceError(err)
		}
		out = hdr
		w.headerWritten = true
	}

	l := uint64(len(w.smallResponseBuf) + len(p))
	// monolit: у тела известной длины nginx пишет один заголовок кадра данных на всё тело (ngx_http_v3_filter_module.c),
	// а не по заголовку на каждый кусок
	if l > 0 && w.contentLen > 0 {
		if !w.dataFramed {
			w.dataFramed = true
			out = (&dataFrame{Length: uint64(w.contentLen)}).Append(out)
		}
		out = append(out, w.smallResponseBuf...)
		out = append(out, p...)
		w.smallResponseBuf = nil
	} else if l > 0 {
		df := &dataFrame{Length: l}
		w.buf = w.buf[:0]
		w.buf = df.Append(w.buf)
		if w.str.qlogger != nil {
			w.str.qlogger.RecordEvent(qlog.FrameCreated{
				StreamID: w.str.StreamID(),
				Raw:      qlog.RawInfo{Length: len(w.buf) + int(l), PayloadLength: int(l)},
				Frame:    qlog.Frame{Frame: qlog.DataFrame{}},
			})
		}
		out = append(out, w.buf...)
		out = append(out, w.smallResponseBuf...)
		out = append(out, p...)
		w.smallResponseBuf = nil
	}
	if len(out) == 0 && !last {
		return 0, nil
	}
	var err error
	if last {
		w.finished = true
		if len(out) == 0 {
			err = w.str.Close()
		} else {
			_, err = w.str.writeLastUnframed(out)
		}
	} else {
		_, err = w.str.writeUnframed(out)
	}
	if err != nil {
		return 0, maybeReplaceError(err)
	}
	return len(p), nil
}

func (w *responseWriter) writeHeader(status int) error {
	buf, err := w.headerBytes(status)
	if err != nil {
		return err
	}
	_, err = w.str.writeUnframed(buf)
	return err
}

func (w *responseWriter) headerBytes(status int) ([]byte, error) {
	var headerFields []qlog.HeaderField // only used for qlog
	var headers bytes.Buffer
	enc := &nginxEncoder{w: &headers}
	if err := enc.WriteField(qpack.HeaderField{Name: ":status", Value: strconv.Itoa(status)}); err != nil {
		return nil, err
	}
	if w.str.qlogger != nil {
		headerFields = append(headerFields, qlog.HeaderField{Name: ":status", Value: strconv.Itoa(status)})
	}

	// Handle trailer fields
	if vals, ok := w.header["Trailer"]; ok {
		for _, val := range vals {
			for _, trailer := range strings.Split(val, ",") {
				// We need to convert to the canonical header key value here because this will be called when using
				// headers.Add or headers.Set.
				trailer = textproto.CanonicalMIMEHeaderKey(strings.TrimSpace(trailer))
				w.declareTrailer(trailer)
			}
		}
	}

	for k, v := range w.header {
		if _, excluded := w.trailers[k]; excluded {
			continue
		}
		// Ignore "Trailer:" prefixed headers
		if strings.HasPrefix(k, http.TrailerPrefix) {
			continue
		}
		for index := range v {
			name := strings.ToLower(k)
			value := v[index]
			if err := enc.WriteField(qpack.HeaderField{Name: name, Value: value}); err != nil {
				return nil, err
			}
			if w.str.qlogger != nil {
				headerFields = append(headerFields, qlog.HeaderField{Name: name, Value: value})
			}
		}
	}

	buf := make([]byte, 0, frameHeaderLen+headers.Len())
	buf = (&headersFrame{Length: uint64(headers.Len())}).Append(buf)
	buf = append(buf, headers.Bytes()...)

	if w.str.qlogger != nil {
		qlogCreatedHeadersFrame(w.str.qlogger, w.str.StreamID(), len(buf), headers.Len(), headerFields)
	}

	return buf, nil
}

// nginxEncoder (monolit): заголовки ответа кодирует так же, как nginx (ngx_http_v3_filter_module.c,
// ngx_http_v3_encode.c), чтобы длина совпадала до байта. Статус 200 — ссылкой на таблицу; server, date, content-type,
// content-length, last-modified и location — имя ссылкой, значение словами; «vary: Accept-Encoding» — ссылкой;
// остальные, включая etag, — имя и значение словами. Строка сжимается по Хаффману, только если так короче;
// длина тела — всегда цифрами как есть
type nginxEncoder struct {
	w      *bytes.Buffer
	prefix bool
}

var nginxNameRef = map[string]uint64{"server": 92, "date": 6, "content-type": 53, "content-length": 4, "last-modified": 10, "location": 12}

func nginxPrefixInt(b []byte, first byte, n uint8, v uint64) []byte {
	k := uint64(1)<<n - 1
	if v < k {
		return append(b, first|byte(v))
	}
	b = append(b, first|byte(k))
	for v -= k; v >= 128; v >>= 7 {
		b = append(b, byte(0x80|(v&0x7f)))
	}
	return append(b, byte(v))
}

func nginxString(b []byte, first, huffman byte, n uint8, s string) []byte {
	if hl := hpack.HuffmanEncodeLength(s); hl < uint64(len(s)) {
		b = nginxPrefixInt(b, first|huffman, n, hl)
		return hpack.AppendHuffmanString(b, s)
	}
	b = nginxPrefixInt(b, first, n, uint64(len(s)))
	return append(b, s...)
}

func (e *nginxEncoder) WriteField(f qpack.HeaderField) error {
	var b []byte
	if !e.prefix {
		e.prefix = true
		b = append(b, 0, 0)
	}
	idx, ref := nginxNameRef[f.Name]
	switch {
	case f.Name == ":status" && f.Value == "200":
		b = nginxPrefixInt(b, 0xc0, 6, 25)
	case f.Name == ":status":
		b = nginxString(nginxPrefixInt(b, 0x50, 4, 25), 0, 0x80, 7, f.Value)
	case f.Name == "content-length" && f.Value == "0":
		b = nginxPrefixInt(b, 0xc0, 6, 4)
	case f.Name == "content-length": // единственное значение, которое nginx пишет цифрами как есть, без Хаффмана
		b = append(nginxPrefixInt(nginxPrefixInt(b, 0x50, 4, 4), 0, 7, uint64(len(f.Value))), f.Value...)
	case f.Name == "vary" && f.Value == "Accept-Encoding":
		b = nginxPrefixInt(b, 0xc0, 6, 59)
	case ref:
		b = nginxString(nginxPrefixInt(b, 0x50, 4, idx), 0, 0x80, 7, f.Value)
	default:
		b = nginxString(nginxString(b, 0x20, 0x08, 3, f.Name), 0, 0x80, 7, f.Value)
	}
	_, err := e.w.Write(b)
	return err
}

func (w *responseWriter) FlushError() error {
	if !w.headerComplete {
		w.WriteHeader(http.StatusOK)
	}
	_, err := w.doWrite(nil, false)
	return err
}

func (w *responseWriter) flushTrailers() {
	if w.trailerWritten {
		return
	}
	if err := w.writeTrailers(); err != nil {
		w.logger.Debug("could not write trailers", "error", err)
	}
}

func (w *responseWriter) Flush() {
	if err := w.FlushError(); err != nil {
		if w.logger != nil {
			w.logger.Debug("could not flush to stream", "error", err)
		}
	}
}

// declareTrailer adds a trailer to the trailer list, while also validating that the trailer has a
// valid name.
func (w *responseWriter) declareTrailer(k string) {
	if !httpguts.ValidTrailerHeader(k) {
		// Forbidden by RFC 9110, section 6.5.1.
		w.logger.Debug("ignoring invalid trailer", slog.String("header", k))
		return
	}
	if w.trailers == nil {
		w.trailers = make(map[string]struct{})
	}
	w.trailers[k] = struct{}{}
}

// writeTrailers will write trailers to the stream if there are any.
func (w *responseWriter) writeTrailers() error {
	// promote headers added via "Trailer:" convention as trailers, these can be added after
	// streaming the status/headers have been written.
	for k := range w.header {
		if strings.HasPrefix(k, http.TrailerPrefix) {
			w.declareTrailer(k)
		}
	}

	if len(w.trailers) == 0 {
		return nil
	}

	trailers := make(http.Header, len(w.trailers))
	for trailer := range w.trailers {
		if vals, ok := w.header[trailer]; ok {
			trailers[strings.TrimPrefix(trailer, http.TrailerPrefix)] = vals
		}
	}

	written, err := writeTrailers(w.str.datagramStream, trailers, w.str.StreamID(), w.str.qlogger)
	if written {
		w.trailerWritten = true
	}
	return err
}

func (w *responseWriter) HTTPStream() *Stream {
	w.hijacked = true
	w.Flush()
	return w.str
}

func (w *responseWriter) wasStreamHijacked() bool { return w.hijacked }

func (w *responseWriter) ReceivedSettings() <-chan struct{} {
	return w.conn.ReceivedSettings()
}

func (w *responseWriter) Settings() *Settings {
	return w.conn.Settings()
}

func (w *responseWriter) SetReadDeadline(deadline time.Time) error {
	return w.str.SetReadDeadline(deadline)
}

func (w *responseWriter) SetWriteDeadline(deadline time.Time) error {
	return w.str.SetWriteDeadline(deadline)
}

// copied from http2/http2.go
// bodyAllowedForStatus reports whether a given response status code
// permits a body. See RFC 2616, section 4.4.
func bodyAllowedForStatus(status int) bool {
	switch {
	case status >= 100 && status <= 199:
		return false
	case status == http.StatusNoContent:
		return false
	case status == http.StatusNotModified:
		return false
	}
	return true
}
