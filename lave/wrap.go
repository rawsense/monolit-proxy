package lave

// Wrap превращает один пакет WireGuard в то, что уходит на провод: сам пакет в форме и пустышки вокруг него,
// как велит форма. emit получает каждый пакет по очереди; срез действителен только до возврата из emit.
//
//	клиент, запрос рукопожатия:  [первая пустышка] пустышки «до» · запрос · пустышки «после»
//	сервер, ответ рукопожатия:   пустышки сервера · ответ
//	данные:                      пакет · мелкие пустышки
//
// Обмен пустышками по кругам перед рукопожатием (Hs.Rounds) ведёт транспорт: ему нужно ждать ответа.
func (c *Codec) Wrap(wg []byte, emit func(pkt []byte)) {
	f := c.form
	buf := c.scratch[:]
	typ := byte(0)
	if len(wg) >= wgMin && wg[1] == 0 && wg[2] == 0 && wg[3] == 0 {
		typ = wg[0]
	}
	switch {
	case c.up && typ == 1 && len(wg) == wgInit:
		if f.Hs.Hello > 0 {
			emit(c.Dummy(buf, f.Hs.Hello))
		}
		for i := 0; i < f.Hs.Before; i++ {
			emit(c.Dummy(buf, c.JunkSize()))
		}
		emit(c.Encode(buf, wg))
		for i := 0; i < f.Hs.After; i++ {
			emit(c.Dummy(buf, c.JunkSize()))
		}
	case !c.up && typ == 2 && len(wg) == wgResp:
		for i := 0; i < f.Hs.Server; i++ {
			emit(c.Dummy(buf, c.JunkSize()))
		}
		emit(c.Encode(buf, wg))
	default:
		if out := c.Encode(buf, wg); out != nil {
			emit(out)
		}
		if typ == 4 {
			for _, n := range c.SmallAfter(true, c.sizes[:0]) {
				emit(c.Dummy(buf, n))
			}
		}
	}
}

// Echo — пустышки, которые надо отправить в ответ на принятый пакет данных (мелкие пустышки встречной стороны).
func (c *Codec) Echo(emit func(pkt []byte)) {
	for _, n := range c.SmallAfter(false, c.sizes[:0]) {
		emit(c.Dummy(c.scratch[:], n))
	}
}

// Round — пустышка i-го круга перед рукопожатием: клиент шлёт свою, сервер отвечает своей. ok=false — кругов больше нет.
func (c *Codec) Round(i int, emit func(pkt []byte)) (ok bool) {
	r := c.form.Hs.Rounds
	if i < 0 || i >= len(r) {
		return false
	}
	n := r[i][1]
	if c.up {
		n = r[i][0]
	}
	emit(c.Dummy(c.scratch[:], n))
	return true
}
