module monolit-gate

go 1.26.0

require (
	github.com/apernet/quic-go v0.59.1-0.20260217092621-db4786c77a22
	github.com/xtls/xray-core v1.260327.0
	golang.org/x/net v0.63.0
)

require (
	github.com/quic-go/qpack v0.6.0 // indirect
	golang.org/x/crypto v0.59.0 // indirect
	golang.org/x/exp v0.0.0-20240506185415-9bf2ced13842 // indirect
	golang.org/x/sys v0.50.0 // indirect
	golang.org/x/text v0.44.0 // indirect
)

// своя копия: ворота объявляют о себе в рукопожатии QUIC то же, что nginx (internal/wire/transport_parameters.go)
replace github.com/apernet/quic-go => ./third_party/quic-go

// своя копия: разбор заголовков с таблицей (dynamic.go), без него нельзя объявить те же настройки HTTP/3, что nginx
replace github.com/quic-go/qpack => ./third_party/qpack
