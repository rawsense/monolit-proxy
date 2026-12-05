// Админка monolit proxy: страницы «Серверы» и «Подписки».
// Нода — второй сервер, ставится командой и сама приходит за настройками. Адрес — ещё один IP этого сервера:
// у него свой список протоколов, в наборе он выбирается как сервер. Подписка человека — набор подключений:
// сервер, мост и протокол; порядок и названия такие, какими их покажет приложение.
(() => {
  const A = window.mpAdmin, $ = (id) => document.getElementById(id)
  const esc = (s) => String(s ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]))
  const toast = (o) => window.toast?.(o)
  const fail = (e) => toast({ type: 'error', title: 'Не получилось', text: e.message })
  const icon = (n) => `<i data-lucide="${n}"></i>`
  const icons = () => window.lucide?.createIcons()
  const busy = async (btn, fn) => { btn.disabled = true; btn.classList.add('is-loading'); try { return await fn() } finally { btn.disabled = false; btn.classList.remove('is-loading') } }
  const plural = (n, a, b, c) => { const m = n % 10, h = n % 100; return m === 1 && h !== 11 ? a : m >= 2 && m <= 4 && (h < 10 || h >= 20) ? b : c }
  // названия приходят с сервера (proto_names); здесь — запас для демо без сервера
  const PROTO = new Proxy({ vision: 'Vision', xhttp: 'XHTTP', hy2: 'Hysteria2', reality: 'Reality', awg: 'AmneziaWG', basalt: 'Basalt', lave: 'Lave' }, { get: (t, k) => A.state?.()?.proto_names?.[k] ?? t[k] })
  const named = (s) => esc(s).replace(/((?:\p{Regional_Indicator}{2})|\u{1F3F4}[\u{E0061}-\u{E007A}]+\u{E007F})\s*/gu, '<span class="mp-flag">$1</span>')
  const S = () => A.state()
  // разметку меняем, только когда она правда другая: обновление раз в минуту не сбивает фокус и перетаскивание
  const put = (el, html) => { if (el._html === html) return false; el._html = html; el.innerHTML = html; icons(); return true }
  const setSelect = (sel, html, value) => { sel.innerHTML = html; sel.value = String(value); sel.dispatchEvent(new Event('change', { bubbles: true })) }

  // ---------- демо: без сервера страницы живут на своих данных ----------
  function demoSeed(s) {
    if (s.kits) return
    const t = Date.now() / 1000
    Object.assign(s, { main: { day: 41.2 * 1024 ** 3, protos: ['vision', 'hy2'], ports: { vision: ['TCP', 443], hy2: ['UDP', 443] } },
      node_ports: { reality: ['TCP', 443], xhttp: ['TCP', 443], vision: ['TCP', 8443], hy2: ['UDP', 443], basalt: ['UDP', 443] }, gate_ready: true,
      sub_hosts: [{ id: 1, name: 'Москва', host: 'msk.example.ru' }],
      addrs: [{ id: 3, kind: 'addr', name: 'Швеция 2', addr: '91.107.202.80', protos: ['hy2'], open: false, live: true, domain: '' }], addr_domain: { can: true, cf: true }, free_ips: ['91.107.202.81', '91.107.202.82'],
      nodes: [{ id: 1, name: 'Москва', addr: '185.104.248.17', mask: 'ya.ru', joined: true, waiting: false, seen: t - 10, up: true, xray: '25.10.15', load: '0.04', xray_ok: true, err: '', online: 2, day: 7.8 * 1024 ** 3 },
        { id: 2, name: 'Германия', addr: '91.107.202.44', mask: 'ya.ru', joined: true, waiting: false, seen: t - 7200, up: false, xray: '25.9.11', load: '', xray_ok: true, err: '', online: 0, day: 0 }],
      kits: [{ id: 1, name: 'Обычный', is_default: true, users: 0, lines: [{ id: 1, name: 'aeza Vision', out: 0, via: 0, proto: 'vision', on: true, problem: '' }, { id: 2, name: 'aeza Hysteria2', out: 0, via: 0, proto: 'hy2', on: true, problem: '' }] },
        { id: 2, name: 'С мостом', is_default: false, users: 0, lines: [{ id: 3, name: 'aeza через «Москва»', out: 0, via: 1, proto: 'reality', on: true, problem: '' }, { id: 4, name: 'aeza напрямую', out: 0, via: 0, proto: 'vision', on: true, problem: '' }, { id: 5, name: 'Германия', out: 2, via: 0, proto: 'reality', on: false, problem: '' }] }] })
    s.users.forEach((u, i) => { u.kit = i < 2 ? 2 : 1 })
    demoCount(s)
  }
  const demoCount = (s) => s.kits.forEach((k) => { k.users = s.users.filter((u) => u.kit === k.id).length })
  let demoId = 100
  async function demoCall(method, path, b = {}) {
    await new Promise((r) => setTimeout(r, 300))
    const s = S(), kit = (id) => s.kits.find((k) => k.id === Number(id)), nm = (id) => id ? [...s.nodes, ...(s.addrs || [])].find((n) => n.id === id).name : s.settings.server_name
    const line = (l, old = {}) => { const out = Number(l.out ?? old.out) || 0, oa = (s.addrs || []).find((a) => a.id === out), via = oa ? 0 : Number(l.via ?? old.via) || 0, e = oa ? 0 : via || out, proto = oa ? (oa.protos.includes(l.proto ?? old.proto) ? (l.proto ?? old.proto) : oa.protos[0]) : e ? ((l.proto ?? old.proto) === 'lave' ? 'lave' : ['vision', 'hy2', 'basalt'].includes(l.proto ?? old.proto) && s.nodes.find((n) => n.id === e)?.domain ? (l.proto ?? old.proto) : (l.proto ?? old.proto) === 'xhttp' ? 'xhttp' : 'reality') : (l.proto in PROTO && l.proto !== 'reality' ? l.proto : old.proto && old.proto !== 'reality' ? old.proto : 'vision')
      return { ...old, out, via, proto, on: l.on ?? old.on ?? true, problem: '', name: String(l.name ?? old.name ?? '').trim() || (via ? `${nm(out)} через «${nm(via)}»` : e ? nm(out) : `${nm(oa ? out : 0)} ${PROTO[proto]}`) } }
    let m, extra = {}
    if (path === 'api/nodes' && method === 'POST' && b.kind === 'addr') {
      const a = { id: ++demoId, kind: 'addr', name: b.name || b.ip, addr: b.ip, protos: [], open: true, live: true }
      s.addrs.push(a); s.free_ips = s.free_ips.filter((x) => x !== b.ip); extra = { node: a.id }
    } else if ((m = /^api\/nodes\/(\d+)$/.exec(path)) && (s.addrs || []).some((a) => a.id === Number(m[1]))) {
      const a = s.addrs.find((x) => x.id === Number(m[1]))
      if (method === 'PATCH') Object.assign(a, { name: b.name || a.name, protos: b.protos || a.protos, open: b.open ?? a.open, domain: (b.domain ?? a.domain ?? '').trim() })
      else { s.addrs = s.addrs.filter((x) => x !== a); s.free_ips.push(a.addr); s.kits.forEach((k) => { k.lines = k.lines.filter((l) => l.out !== a.id) }) }
      s.kits.forEach((k) => k.lines.forEach((l) => { if (l.out === a.id) l.problem = a.protos.includes(l.proto) ? '' : `На адресе «${a.name}» ${PROTO[l.proto]} выключен` }))
    } else if (path === 'api/nodes' && method === 'POST') {
      const n = { id: ++demoId, name: b.name, addr: '', mask: 'ya.ru', joined: false, waiting: true, seen: 0, up: false, xray: '', load: '', xray_ok: true, err: '', online: 0, day: 0 }
      s.nodes.push(n); extra = { node: n.id, command: `bash <(curl -fsSL https://${s.settings.domain}/s/_n/install.sh) --join 7Kq2vXb9mT4wDemo` }
      setTimeout(() => { if (s.nodes.includes(n)) { Object.assign(n, { joined: true, waiting: false, up: true, addr: '185.104.248.' + (n.id % 200), seen: Date.now() / 1000, xray: '25.10.15', load: '0.02' }); A.setState(s) } }, 5000)
    } else if ((m = /^api\/nodes\/(\d+)(\/token)?$/.exec(path))) {
      const n = s.nodes.find((x) => x.id === Number(m[1]))
      if (m[2]) extra = { command: `bash <(curl -fsSL https://${s.settings.domain}/s/_n/install.sh) --join 9Zp4nWc2kR8sDemo` }
      else if (method === 'PATCH') { Object.assign(n, { name: b.name || n.name, mask: b.mask || n.mask, domain: b.domain ?? n.domain, ru_direct: !!b.ru_direct, udp: b.udp || n.udp || 'hy2', gate: (b.udp || n.udp) === 'basalt', tls: false, cert_err: '' }); if (n.domain) setTimeout(() => { n.tls = true; A.setState(s) }, 4000) }
      else { s.nodes = s.nodes.filter((x) => x !== n); s.kits.forEach((k) => { k.lines = k.lines.filter((l) => l.out !== n.id && l.via !== n.id) }) }
    } else if (path === 'api/kits/assign') { s.users.forEach((u) => { if (b.kits[u.id]) u.kit = Number(b.kits[u.id]) }) }
    else if (path === 'api/kits') { const k = { id: ++demoId, name: b.name, is_default: false, users: 0, lines: [] }; s.kits.push(k); extra = { kit: k.id } }
    else if ((m = /^api\/kits\/(\d+)(\/lines|\/order|\/users)?$/.exec(path))) {
      const k = kit(m[1])
      if (m[2] === '/lines') k.lines.push({ id: ++demoId, ...line(b) })
      else if (m[2] === '/order') k.lines.sort((x, y) => b.ids.indexOf(x.id) - b.ids.indexOf(y.id))
      else if (m[2] === '/users') { const def = s.kits.find((x) => x.is_default).id; s.users.forEach((u) => { if (b.ids.includes(u.id)) u.kit = k.id; else if (u.kit === k.id && k.id !== def) u.kit = def }) }
      else if (method === 'PATCH') { if (b.name) k.name = b.name; if (b.title !== undefined) k.title = b.title; if (b.support_url !== undefined) k.support_url = b.support_url; if (b.is_default) s.kits.forEach((x) => { x.is_default = x === k }) }
      else { if (k.is_default) throw new Error('Этот набор получают новые люди. Сначала назначьте другой'); const def = s.kits.find((x) => x.is_default).id; s.users.forEach((u) => { if (u.kit === k.id) u.kit = def }); s.kits = s.kits.filter((x) => x !== k) }
    } else if ((m = /^api\/lines\/(\d+)$/.exec(path))) {
      for (const k of s.kits) { const i = k.lines.findIndex((l) => l.id === Number(m[1])); if (i < 0) continue; if (method === 'DELETE') k.lines.splice(i, 1); else k.lines[i] = line(b, k.lines[i]) }
    }
    demoCount(s); return { ...extra, ...s }
  }
  // Ответ сервера на любое изменение — всё состояние админки целиком
  async function call(method, path, body) {
    const r = A.demo() ? await demoCall(method, path, body) : await A.api(method, path, body)
    if (r.kits) A.setState(r)
    return r
  }

  // ---------- страницы ----------
  let page = 'home'
  const items = () => document.querySelectorAll('.side-item[data-page]')
  const mark = () => { document.querySelectorAll('.side-item[aria-current]').forEach((x) => x.removeAttribute('aria-current')); document.querySelector(`.side-item[data-page="${page}"]`).setAttribute('aria-current', 'page') }
  // адрес страницы — в ссылке (#users, #set …): перезагрузка и «назад» возвращают на неё, а не на главную.
  // Решётка, а не путь: админка отдаётся одним файлом, и относительные ссылки на api и файлы не ломаются
  const pages = [...items()].map((a) => a.dataset.page)
  const fromUrl = () => { const p = decodeURIComponent(location.hash.slice(1)); return pages.includes(p) ? p : 'home' }
  const opened = (p) => document.dispatchEvent(new CustomEvent('mp-page', { detail: p }))
  function go(p, push = true) {
    if (p === page) return
    if (push) history.pushState(null, '', p === 'home' ? location.pathname + location.search : '#' + p)
    const o = $('mp-page-' + page), n = $('mp-page-' + p); page = p; mark()
    o.classList.add('out')
    setTimeout(() => { o.hidden = true; o.classList.remove('out'); n.classList.add('out'); n.hidden = false; paint(); opened(p); void n.offsetWidth; n.classList.remove('out') }, 200)
  }
  items().forEach((a) => a.addEventListener('click', (e) => { e.preventDefault(); go(a.dataset.page) }))
  addEventListener('popstate', () => go(fromUrl(), false))
  // открыли по ссылке на страницу: показываем её сразу, без перехода; заполняем, когда скрипты загружены и состояние пришло
  const first = fromUrl()
  if (first !== 'home') {
    $('mp-page-home').hidden = true; $('mp-page-' + first).hidden = false; page = first; mark()
    addEventListener('DOMContentLoaded', () => {
      if (S()?.users) { paint(); opened(first); return }
      const kick = () => { document.removeEventListener('mp-state', kick); paint(); opened(first) }
      document.addEventListener('mp-state', kick)
    })
  }
  // пункт меню, открывший шторку, после её закрытия отдаёт отметку обратно странице
  document.querySelectorAll('dialog').forEach((d) => d.addEventListener('close', () => setTimeout(mark, 0)))

  // ---------- серверы: этот сервер, ноды, адреса ----------
  const node = (id) => S().nodes.find((n) => n.id === Number(id))
  const addr = (id) => (S().addrs || []).find((a) => a.id === Number(id))
  const nodeName = (id) => id ? (node(id) || addr(id))?.name || 'удалённый сервер' : S().settings.server_name
  function usage(id) {
    const ls = S().kits.flatMap((k) => k.lines.filter((l) => l.on)), to = id ? [...new Set(ls.filter((l) => l.via === id).map((l) => nodeName(l.out)))] : []
    const parts = []; if (ls.some((l) => l.out === id)) parts.push('Сервер'); if (to.length) parts.push('Мост на ' + to.join(', '))
    return parts.join(', ') || 'Не используется'
  }
  const since = (t) => { const m = Math.max(1, Math.round((Date.now() / 1000 - t) / 60)), h = Math.round(m / 60), d = Math.round(h / 24); return m < 90 ? `${m} мин` : h < 36 ? `${h} ч` : `${d} ${plural(d, 'день', 'дня', 'дней')}` }
  const stText = (n) => n.waiting && !n.joined ? 'Ждёт команду' : n.up ? (n.err ? 'Ошибка настроек' : n.xray_ok ? 'На связи' : 'Xray не запущен') : n.joined ? 'Нет связи ' + since(n.seen) : 'Не подключалась'
  const stKind = (n) => n.up && !n.err && n.xray_ok ? 'is-ok' : n.up || (n.waiting && !n.joined) ? 'is-warn' : 'is-bad'
  function paintNodes() {
    const s = S(), peopleOn = s.users.filter((u) => u.online?.length).length
    // адрес живёт, пока жив сам сервер; свой счёт людей и трафика у него не ведётся
    const adRows = (s.addrs || []).map((a) => ({ ...a, ad: true, up: a.live && s.xray.ok, joined: true, err: '', xray_ok: true }))
    const rows = [{ id: 0, name: s.settings.server_name, addr: s.settings.domain, up: s.xray.ok, joined: true, err: '', xray_ok: true, online: peopleOn, day: s.main.day, main: true }, ...adRows, ...s.nodes]
    const kind = (n) => n.main ? 'Этот сервер' : n.ad ? 'Адрес' : 'Нода'
    const st = (n) => n.main ? (n.up ? 'На связи' : 'Xray не отвечает') : n.ad ? adText(n) : stText(n)
    const sk = (n) => n.main ? (n.up ? 'is-ok' : 'is-bad') : n.ad ? adKind(n) : stKind(n)
    put($('nd-rows'), rows.map((n) => `<tr tabindex="0" data-id="${n.id}" class="${n.up || n.waiting ? '' : 'is-down'}">
      <th scope="row"><span class="mp-who">${esc(n.name)}</span><span class="mp-what">${esc(n.addr || 'адрес появится после команды')}</span>
        <span class="mp-m"><span class="mp-m-note">${n.main ? esc(usage(n.id)) : kind(n) + ', ' + esc(usage(n.id).toLowerCase())}</span><span class="mp-m-exp${n.up ? '' : ' is-expired'}">${esc(st(n))}</span><span class="mp-m-use">${n.up && !n.ad ? n.online + ' в сети' : ''}</span></span></th>
      <td>${kind(n)}</td><td>${esc(usage(n.id))}</td><td class="mp-nd-st"><span class="mp-st ${sk(n)}"><span class="dot"></span>${esc(st(n))}</span></td>
      <td class="num">${n.up && !n.ad ? n.online : ''}</td><td class="num">${n.up && n.day ? A.bytes(n.day) : ''}</td></tr>`).join(''))
    const bad = s.nodes.filter((n) => n.joined && (!n.up || n.err || !n.xray_ok)).length + (s.xray.ok ? 0 : 1)
    $('nd-count').textContent = rows.length; $('nd-dot').hidden = !bad; $('nd-count').hidden = !!bad
    if ($('nd-sheet').open && sheetId) fillSheet(false)
    if ($('ad-sheet').open && adId) fillAd(false)
    if ($('nd-add').open && addId) checkJoined()
  }

  let sheetId = 0
  function fillSheet(form = true) {
    const n = node(sheetId); if (!n) { $('nd-sheet').close(); return }
    $('nd-s-t').textContent = n.name; $('nd-s-ip').textContent = n.addr || 'ещё не подключалась'
    $('nd-s-badge').className = 'badge badge-' + { 'is-ok': 'success', 'is-warn': 'warning', 'is-bad': 'danger' }[stKind(n)]; $('nd-s-badge').lastElementChild.textContent = stText(n)
    $('nd-s-seen').textContent = n.up && n.seen ? 'отчёт ' + since(n.seen) + ' назад' : ''
    $('nd-s-err').hidden = !n.err; $('nd-s-err-t').textContent = n.err
    put($('nd-s-kv'), [['Занята', usage(n.id)], ['Xray', n.xray || 'нет данных'], ['В сети', n.up ? n.online : 'нет данных'], ['За сутки', n.day ? A.bytes(n.day) : '0'], ['Нагрузка', n.load || 'нет данных']].map(([k, v]) => `<div><dt>${k}</dt><dd>${esc(v)}</dd></div>`).join(''))
    if (form) { const f = $('nd-s-form'); f.name.value = n.name; f.mask.value = n.mask; f.domain.value = n.domain || ''; f.ru_direct.checked = !!n.ru_direct; setSelect(f.udp, ['hy2', 'basalt'].map((p) => `<option value="${p}">${esc(PROTO[p])}</option>`).join(''), n.udp || 'hy2'); window.fieldError?.(f.domain, ''); window.fieldError?.(f.mask, '') }
    // UDP 443 у ноды один: на нём либо Hysteria2, либо ворота Basalt. Выбирать есть смысл, когда у ноды есть сертификат
    $('nd-s-udp-f').hidden = !n.domain
    $('nd-s-udp-h').textContent = n.udp !== 'basalt' ? '' : !S().gate_ready ? 'В этой установке нет ворот: обновите сервер до свежего релиза' : n.tls && !n.gate ? 'Ворота на ноде ещё не запустились' : ''
    const h = $('nd-s-dom-h'); h.textContent = !n.domain ? '' : n.tls ? `Сертификат выпущен, на ноде работают Vision и ${PROTO[n.udp === 'basalt' ? 'basalt' : 'hy2']}` : n.old_agent ? 'На ноде старый агент, он не умеет выпускать сертификат. Запустите на ней «Команду для переустановки»' : n.cert_err ? 'Сертификат не выпустился: ' + n.cert_err : 'Нода выпускает сертификат, это до минуты'
    h.classList.toggle('mp-warn', !!n.domain && !n.tls && (!!n.cert_err || !!n.old_agent))
    // с доменом и сертификатом Reality маскируется под сам домен ноды: чужой сайт не используется, поле только путает
    $('nd-s-form').mask.closest('.field').hidden = !!n.tls
  }
  const openRow = (id) => { if (!Number(id)) { document.querySelector('.side-item[data-page="srv"]').click(); return } if (addr(id)) { adId = Number(id); fillAd(); $('ad-sheet').showModal(); return } sheetId = Number(id); fillSheet(); $('nd-sheet').showModal() }

  // ---------- адрес этого сервера ----------
  let adId = 0
  const adText = (a) => !a.live ? 'Адреса нет на сервере' : !a.protos.length ? 'Ничего не принимает' : a.protos.map((p) => PROTO[p]).join(', ')
  const adKind = (a) => !a.live ? 'is-bad' : a.protos.length && a.up !== false ? 'is-ok' : 'is-warn'
  function fillAd(form = true) {
    const a = addr(adId); if (!a) { $('ad-sheet').close(); return }
    if (form) $('ad-s-chk-r').textContent = 'Открывается ли из России и нет ли его в списке блокировок'
    $('ad-s-t').textContent = a.name; $('ad-s-ip').textContent = a.addr
    $('ad-s-badge').className = 'badge badge-' + { 'is-ok': 'success', 'is-warn': 'warning', 'is-bad': 'danger' }[adKind(a)]; $('ad-s-badge').lastElementChild.textContent = a.live ? (a.protos.length ? 'Принимает людей' : 'Ничего не принимает') : 'Адреса нет на сервере'
    put($('ad-s-kv'), [['Занят', usage(a.id)], ['Сервер', S().settings.server_name]].map(([k, v]) => `<div><dt>${k}</dt><dd>${esc(v)}</dd></div>`).join(''))
    if (!form) return
    const f = $('ad-s-form'); f.name.value = a.name; f.open.checked = !!a.open; f.domain.value = a.domain || ''
    $('ad-s-dom-f').hidden = !S().addr_domain?.can
    $('ad-s-dom-h').textContent = S().addr_domain?.cf ? 'A-запись в Cloudflare поставится сама, сертификат выпустится при сохранении' : `A-запись домена должна указывать на ${a.addr}, сертификат выпустится при сохранении`
    // выбирать можно из того, что на этом сервере включено; порт справа — тот же, что у сервера
    $('ad-s-protos').innerHTML = (S().main?.protos || []).map((p) => `<label class="choice"><input type="checkbox" role="switch" class="switch" name="p" value="${p}"${a.protos.includes(p) ? ' checked' : ''}><span>${esc(label({ proto: p, out: 0, via: 0 }))}</span><span class="mp-ad-port">${portOf(p, 0)}</span></label>`).join('')
    $('ad-s-open-f').hidden = !S().guard?.on
  }
  $('ad-s-form').addEventListener('submit', (e) => {
    e.preventDefault(); const f = e.target
    busy(document.querySelector('[form="ad-s-form"]'), async () => {
      try { await call('PATCH', 'api/nodes/' + adId, { name: f.name.value, protos: [...f.querySelectorAll('[name=p]:checked')].map((x) => x.value), open: f.open.checked, ...(S().addr_domain?.can ? { domain: f.domain.value } : {}) }); $('ad-sheet').close(); toast({ type: 'success', title: 'Адрес сохранён', text: addr(adId)?.name }) }
      catch (err) { fail(err) }
    })
  })
  // проверка адреса: точки в России открывают TCP 443, адрес ищется в выгрузке блокировок
  const CHK = 'Открывается ли из России и нет ли его в списке блокировок'
  const chkText = (c) => {
    const lst = c.listed === true ? 'есть в списке блокировок' : c.listed === false ? 'в списке блокировок нет' : 'список блокировок не ответил'
    if (c.state === 'closed') return `TCP 443 на адресе закрыт, из России не проверить; ${lst}`
    if (c.state === 'ok') return `Открывается из России: ${c.ru_ok} из ${c.ru_all} точек, ${lst}`
    if (c.state === 'blocked') return `Не открывается из России: ${c.failed.join(', ') || 'часть точек'}; ${lst}`
    if (c.state === 'down') return `Не отвечает ни из России, ни из-за границы; ${lst}`
    return `${c.error || 'Точки проверки не ответили'}; ${lst}`
  }
  $('ad-s-chk').addEventListener('click', () => {
    const a = addr(adId), out = $('ad-s-chk-r'); if (!a) return
    busy($('ad-s-chk'), async () => {
      out.textContent = 'Проверяю, это до полуминуты'
      try {
        const c = A.demo() ? { state: 'ok', ru_ok: 4, ru_all: 4, failed: [], listed: false } : (await A.api('POST', `api/nodes/${a.id}/check`)).check
        if (adId === a.id) out.textContent = chkText(c)
      } catch (err) { out.textContent = CHK; fail(err) }
    })
  })
  $('ad-s-del').addEventListener('click', async () => {
    const a = addr(adId), used = S().kits.flatMap((k) => k.lines).filter((l) => l.out === a.id).length
    if (!await A.confirm(`Убрать адрес «${a.name}»?`, used ? `Из подписок пропадёт ${used} ${plural(used, 'подключение', 'подключения', 'подключений')} на нём` : 'В подписках он не используется', 'Убрать')) return
    try { await call('DELETE', 'api/nodes/' + a.id); $('ad-sheet').close(); toast({ type: 'success', title: 'Адрес убран', text: a.name }) } catch (err) { fail(err) }
  })
  $('ad-add-btn').addEventListener('click', (e) => busy(e.currentTarget, async () => {
    if (!A.demo()) await A.api('GET', 'api/server').catch(() => {}), await A.refresh?.()   // сервер перечитывает свои адреса
    const f = $('ad-add-form'), free = S().free_ips || []
    setSelect(f.ip, free.map((ip) => `<option value="${ip}">${ip}</option>`).join(''), free[0] || ''); f.name.value = ''
    $('ad-add-ip-f').hidden = $('ad-add-name-f').hidden = !free.length; $('ad-add-none').hidden = !!free.length; $('ad-add-ok').disabled = !free.length
    $('ad-add').showModal()
  }))
  $('ad-add-form').addEventListener('submit', (e) => {
    e.preventDefault(); const f = e.target
    busy($('ad-add-ok'), async () => {
      try { const r = await call('POST', 'api/nodes', { kind: 'addr', ip: f.ip.value, name: f.name.value.trim() }); $('ad-add').close(); adId = r.node; fillAd(); $('ad-sheet').showModal() } catch (err) { fail(err) }
    })
  })
  $('nd-rows').addEventListener('click', (e) => { const tr = e.target.closest('tr'); if (tr) openRow(tr.dataset.id) })
  $('nd-rows').addEventListener('keydown', (e) => { if (e.key === 'Enter' && e.target.matches('tr')) openRow(e.target.dataset.id) })
  $('nd-s-form').addEventListener('submit', (e) => {
    e.preventDefault(); const f = e.target
    busy(document.querySelector('[form="nd-s-form"]'), async () => {
      try { await call('PATCH', 'api/nodes/' + sheetId, { name: f.name.value, mask: f.mask.value, domain: f.domain.value, ru_direct: f.ru_direct.checked, udp: f.udp.value }); $('nd-sheet').close(); toast({ type: 'success', title: 'Нода сохранена', text: 'Настройки дойдут до неё за полминуты' }) }
      catch (err) { /маскировк/i.test(err.message) ? window.fieldError?.(f.mask, err.message) : /домен/i.test(err.message) ? window.fieldError?.(f.domain, err.message) : fail(err) }
    })
  })
  $('nd-s-del').addEventListener('click', async () => {
    const n = node(sheetId), used = S().kits.flatMap((k) => k.lines).filter((l) => l.out === n.id || l.via === n.id).length
    if (!await A.confirm(`Убрать ноду «${n.name}»?`, used ? `Из подписок пропадёт ${used} ${plural(used, 'подключение', 'подключения', 'подключений')} через неё. Сам сервер останется как есть` : 'Сам сервер останется как есть', 'Убрать')) return
    try { await call('DELETE', 'api/nodes/' + n.id); $('nd-sheet').close(); toast({ type: 'success', title: 'Нода убрана', text: n.name }) } catch (err) { fail(err) }
  })

  // новая нода: создаётся сразу, чтобы команда была видна без лишнего шага; закрыли, не скопировав, — убираем
  let addId = 0, addCopied = false, addPoll = 0, addName = ''
  function showCmd(cmd) { $('nd-add-cmd').textContent = cmd; $('nd-add-copy').dataset.copy = cmd; $('nd-add-wait').classList.remove('ready'); $('nd-add-ok').disabled = true; addCopied = false }
  function checkJoined() {
    const n = node(addId); if (!n) return
    const ok = n.joined && !n.waiting
    $('nd-add-wait').classList.toggle('ready', ok); $('nd-add-ok').disabled = !ok; $('nd-add-ip').textContent = n.addr
  }
  async function openAdd(reId) {
    const f = $('nd-add-form')
    try {
      if (reId) { const r = await call('POST', `api/nodes/${reId}/token`); addId = reId; f.name.value = addName = node(reId).name; showCmd(r.command) }
      else { addName = 'Нода ' + (S().nodes.length + 1); const r = await call('POST', 'api/nodes', { name: addName }); addId = r.node; f.name.value = ''; f.name.placeholder = addName; showCmd(r.command) }
    } catch (err) { return fail(err) }
    $('nd-add-t').textContent = reId ? 'Переустановка ноды' : 'Новая нода'
    $('nd-add').showModal()
    clearInterval(addPoll); addPoll = setInterval(() => { if (!A.demo()) A.refresh() }, 3000)
  }
  $('nd-add-btn').addEventListener('click', (e) => busy(e.currentTarget, () => openAdd(0)))
  $('nd-s-again').addEventListener('click', () => { const id = sheetId; $('nd-sheet').close(); openAdd(id) })
  $('nd-add-copy').addEventListener('click', () => { addCopied = true })
  const saveAddName = async () => { const v = $('nd-add-form').name.value.trim(); if (v && v !== addName && node(addId)) { addName = v; await call('PATCH', 'api/nodes/' + addId, { name: v }).catch(fail) } }
  $('nd-add-form').name.addEventListener('change', saveAddName)
  $('nd-add-form').addEventListener('submit', async (e) => { e.preventDefault(); await saveAddName(); $('nd-add').close() })
  $('nd-add').addEventListener('close', () => {
    clearInterval(addPoll); const n = node(addId), id = addId; addId = 0
    if (n && !n.joined && !addCopied) call('DELETE', 'api/nodes/' + id).catch(() => {})
  })

  // ---------- подписки ----------
  let kitId = 0, tabsHtml = ''
  let viaFill = false   // список адресов заполняется из состояния: это не выбор человека
  const kit = () => S().kits.find((k) => k.id === kitId) || S().kits[0]
  // основной вход сервера переключён на Reality: подключение Vision этого сервера на деле Reality
  const label = (l) => !l.via && !l.out && l.proto === 'vision' && S().main?.reality ? PROTO.reality : PROTO[l.proto] || l.proto
  // порт входа — справа в каждой строке раскрытого списка протоколов (data-meta). e — нода, на которую приходит человек (0 — этот сервер)
  const portOf = (p, e) => { const [t, n] = (e && p === 'lave' ? ['UDP', node(e)?.lave_port] : (e ? S().node_ports : S().main?.ports)?.[p]) || []; return n ? `${t} ${n}` : '' }
  // подключение идёт на адрес сервера по UDP, а защита прямого входа на этом адресе не снята: чужие устройства не пройдут
  const shut = (l) => { const a = !l.via && addr(l.out); return !!a && !l.problem && !!S().guard?.on && !a.open && ['hy2', 'basalt', 'lave', 'awg'].includes(l.proto) }
  const chain = (l) => `<span class="mp-chain"><span class="mp-hops">${l.via ? esc(nodeName(l.via)) + icon('arrow-right') + esc(nodeName(l.out)) : esc(nodeName(l.out))}</span><span class="badge badge-mono">${label(l)}</span>${l.problem ? `<span class="badge badge-warning" data-tip="${esc(l.problem)}">${l.starting ? 'запускается' : 'не работает'}</span>` : shut(l) ? `<span class="badge badge-warning" data-tip="Вход по UDP на «${esc(nodeName(l.out))}» открыт только адресам из списка защиты">закрыт защитой</span>` : ''}</span>`
  const lineRow = (l) => `<div class="alist-row mp-line${l.on ? '' : ' is-off'}" data-id="${l.id}">
      <button type="button" class="icon-btn icon-btn-sm mp-grip" aria-label="Переместить «${esc(l.name)}»">${icon('grip-vertical')}</button>
      <button type="button" class="mp-line-open"><b>${named(l.name)}</b>${chain(l)}</button>
      <input type="checkbox" role="switch" class="switch" aria-label="Показывать «${esc(l.name)}»"${l.on ? ' checked' : ''}></div>`
  function paintSubs() {
    const s = S(), k = kit(); kitId = k.id
    const th = s.kits.map((x) => `${x.id}:${x.name}`).join('|')
    if (th !== tabsHtml) {
      tabsHtml = th
      // вкладки библиотека запускает один раз на элемент: набор сменился — ставим новый элемент
      const box = document.createElement('div'); box.className = 'tabs'; box.id = 'kit-tabs'; box.setAttribute('role', 'tablist'); box.setAttribute('aria-label', 'Наборы')
      box.innerHTML = '<span class="line"></span>' + s.kits.map((x) => `<button class="tab" role="tab" aria-selected="${x.id === k.id}" data-kit="${x.id}">${esc(x.name)}<span class="mp-n">${x.users}</span></button>`).join('')
      $('kit-tabs').replaceWith(box); box.addEventListener('pick', pickKit); window.initInputs?.(box.parentElement)
    }
    s.kits.forEach((x) => { const n = $('kit-tabs').querySelector(`[data-kit="${x.id}"] .mp-n`); if (n && n.textContent !== String(x.users)) n.textContent = x.users })
    const cur = $('kit-tabs').querySelector(`[data-kit="${k.id}"]`)
    if (cur && cur.getAttribute('aria-selected') !== 'true') $('kit-tabs').select?.(cur, false)
    if (!dragging) put($('ln-list'), k.lines.map(lineRow).join('')) && window.initLayers?.($('ln-list'))
    $('ln-list').hidden = !k.lines.length; $('ln-empty').hidden = !!k.lines.length
    if (document.activeElement !== $('kit-name')) $('kit-name').value = k.name
    if (document.activeElement !== $('kit-title')) $('kit-title').value = k.title || ''
    if (document.activeElement !== $('kit-support')) $('kit-support').value = k.support_url || ''
    // адрес ссылки на подписку: выбирать есть из чего, только когда у какой-нибудь ноды своя страница
    const hosts = S().sub_hosts || [], via = $('kit-via'), main = S().settings.domain
    $('kit-via-f').hidden = !hosts.length
    if (hosts.length && document.activeElement !== via) {
      const cur = k.sub_via === '0' ? '0' : String((hosts.find((x) => x.host === k.sub_host) || hosts[0]).id)
      viaFill = true
      setSelect(via, hosts.map((x) => `<option value="${x.id}" data-meta="${esc(x.name)}">${esc(x.host)}</option>`).join('') + `<option value="0" data-meta="${esc(S().settings.server_name)}">${esc(main)}</option>`, cur)
      viaFill = false
    }
    $('kit-def').checked = k.is_default; $('kit-def').disabled = k.is_default
    const mine = s.users.filter((u) => u.kit === k.id)
    put($('kit-avs'), mine.slice(0, 3).map((u) => `<span class="avatar avatar-md" data-hue="${u.id % 6 + 1}">${esc(u.name.trim()[0]?.toUpperCase() || '?')}</span>`).join('') + (mine.length > 3 ? `<span class="avatar avatar-md avatar-more">+${mine.length - 3}</span>` : '') || '<span class="mp-note">Никого</span>')
    $('kit-del-sec').hidden = k.is_default
  }
  function pickKit(e) {
    const box = $('kit-box'); box.classList.add('out')
    setTimeout(() => { kitId = Number(e.detail.dataset.kit); paintSubs(); box.classList.remove('out') }, 200)
  }
  $('kit-new').addEventListener('click', () => { window.fieldError?.($('kit-form').name, ''); $('kit-form').name.value = ''; $('kit-dlg').showModal() })
  $('kit-form').addEventListener('submit', (e) => {
    e.preventDefault(); const name = e.target.name.value.trim(); if (!name) return window.fieldError?.(e.target.name, 'Нужно название')
    busy(e.target.querySelector('[type=submit]'), async () => { try { const r = await call('POST', 'api/kits', { name }); kitId = r.kit; $('kit-dlg').close(); paintSubs() } catch (err) { fail(err) } })
  })
  $('kit-name').addEventListener('change', async (e) => { const v = e.target.value.trim(); if (!v) { e.target.value = kit().name; return } try { await call('PATCH', 'api/kits/' + kitId, { name: v }) } catch (err) { fail(err) } })
  $('kit-via').addEventListener('change', async (e) => { if (viaFill) return; try { await call('PATCH', 'api/kits/' + kitId, { sub_via: e.target.value }) } catch (err) { fail(err) } })
  for (const [id, key] of [['kit-title', 'title'], ['kit-support', 'support_url']])
    $(id).addEventListener('change', async (e) => { const v = e.target.value.trim(); e.target.value = v; try { await call('PATCH', 'api/kits/' + kitId, { [key]: v }) } catch (err) { fail(err) } })
  $('kit-def').addEventListener('change', async (e) => { if (!e.target.checked) return; try { await call('PATCH', 'api/kits/' + kitId, { is_default: true }) } catch (err) { e.target.checked = false; fail(err) } })
  $('kit-del').addEventListener('click', async () => {
    const k = kit(), def = S().kits.find((x) => x.is_default)
    if (!await A.confirm(`Удалить набор «${k.name}»?`, k.users ? `${k.users} ${plural(k.users, 'человек перейдёт', 'человека перейдут', 'человек перейдут')} на набор «${def.name}»` : 'Им никто не пользуется', 'Удалить')) return
    try { kitId = def.id; await call('DELETE', 'api/kits/' + k.id); toast({ type: 'success', title: 'Набор удалён', text: k.name }) } catch (err) { fail(err) }
  })
  // наборы людей: все люди списком, у каждого справа его набор
  $('kit-who').addEventListener('click', () => {
    const ks = S().kits, us = S().users
    $('who-list').innerHTML = us.length ? us.map((u) => `<div class="mp-who-row"><span>${esc(u.name)}</span><select class="select input-sm" data-u="${u.id}" aria-label="Набор для «${esc(u.name)}»">${ks.map((k) => `<option value="${k.id}"${k.id === u.kit ? ' selected' : ''}>${esc(k.name)}</option>`).join('')}</select></div>`).join('') : '<p class="mp-note">Людей пока нет</p>'
    window.enhanceSelects?.($('who-list')); $('who-dlg').showModal()
  })
  $('who-form').addEventListener('submit', (e) => {
    e.preventDefault(); const kits = {}
    $('who-list').querySelectorAll('select[data-u]').forEach((sel) => { const u = S().users.find((x) => x.id === Number(sel.dataset.u)); if (u && Number(sel.value) !== u.kit) kits[u.id] = Number(sel.value) })
    if (!Object.keys(kits).length) return $('who-dlg').close()
    busy(e.target.querySelector('[type=submit]'), async () => { try { await call('POST', 'api/kits/assign', { kits }); $('who-dlg').close() } catch (err) { fail(err) } })
  })

  // подключение: правка в окне
  let lineId = 0
  const lForm = $('ln-form'), lineOf = (id) => kit().lines.find((l) => l.id === Number(id))
  function fillProto(keep) {
    const oa = addr(lForm.out.value), e = oa ? 0 : Number(lForm.via.value) || Number(lForm.out.value), list = oa ? oa.protos.filter((p) => S().main.protos.includes(p)) : e ? ['reality', 'xhttp', ...(node(e)?.domain ? ['vision', node(e).udp === 'basalt' ? 'basalt' : 'hy2'] : []), ...(S().lave_ready ? ['lave'] : [])] : S().main.protos
    setSelect(lForm.proto, list.map((p) => `<option value="${p}" data-meta="${portOf(p, e)}">${label({ proto: p, out: e, via: 0 })}</option>`).join(''), list.includes(keep) ? keep : list[0])
  }
  function fillVia(keep) {
    const out = Number(lForm.out.value), list = addr(out) ? [] : S().nodes.filter((n) => n.id !== out)   // к адресу этого сервера мост не нужен
    lForm.via.disabled = !!addr(out)
    setSelect(lForm.via, '<option value="0">Без моста</option>' + list.map((n) => `<option value="${n.id}">${esc(n.name)}</option>`).join(''), list.some((n) => n.id === Number(keep)) ? keep : 0)
  }
  let filling = false, lineExit = [0, 'direct']
  // AmneziaWG идёт мимо Xray: выход ему не задать
  const fillExit = () => window.mpExits?.fill(lForm.exit, lForm.exit_fail, lineExit[0], lineExit[1], 'Как у человека', lForm.proto.value === 'awg' ? 'Нельзя для AmneziaWG' : lForm.proto.value === 'lave' && (addr(lForm.out.value) || !(Number(lForm.via.value) || Number(lForm.out.value))) ? 'Нельзя для Lave на этом сервере' : '')
  lForm.proto.addEventListener('change', () => { if (lForm.exit.options.length && !lForm.exit.disabled) lineExit = [Number(lForm.exit.value) || 0, lForm.exit_fail.value]; fillExit() })
  function openLine(l) {
    lineId = l ? l.id : 0; filling = true
    $('ln-dlg-t').textContent = l ? 'Подключение' : 'Новое подключение'; $('ln-del').hidden = !l
    lForm.name.value = l ? l.name : ''; lForm.name.placeholder = l ? '' : 'Подставится само'
    setSelect(lForm.out, [{ id: 0, name: S().settings.server_name }, ...(S().addrs || []).map((a) => ({ ...a, meta: a.addr })), ...S().nodes].map((n) => `<option value="${n.id}"${n.meta ? ` data-meta="${esc(n.meta)}"` : ''}>${esc(n.name)}</option>`).join(''), l ? l.out : 0)
    fillVia(l ? l.via : 0); fillProto(l ? l.proto : ''); filling = false
    lineExit = l ? [l.exit, l.exit_fail] : [0, 'direct']; fillExit()
    $('ln-dlg').showModal()
  }
  // сменился сервер или мост: в новом подключении протокол снова по умолчанию, иначе Vision «переезжал» на ноду
  const keepProto = () => lineId ? lForm.proto.value : ''
  lForm.out.addEventListener('change', () => { if (filling) return; filling = true; fillVia(lForm.via.value); fillProto(keepProto()); filling = false })
  lForm.via.addEventListener('change', () => { if (filling) return; filling = true; fillProto(keepProto()); filling = false })
  $('ln-list').addEventListener('click', (e) => { const b = e.target.closest('.mp-line-open'); if (b) openLine(lineOf(b.closest('.mp-line').dataset.id)) })
  $('ln-add').addEventListener('click', () => openLine(null))
  lForm.addEventListener('submit', (e) => {
    e.preventDefault(); const body = { name: lForm.name.value, out: Number(lForm.out.value), via: Number(lForm.via.value), proto: lForm.proto.value, ...(lForm.exit.options.length ? { exit: Number(lForm.exit.value) || 0, exit_fail: lForm.exit_fail.value } : {}) }
    busy(lForm.querySelector('[type=submit]'), async () => {
      try { await call(lineId ? 'PATCH' : 'POST', lineId ? 'api/lines/' + lineId : `api/kits/${kitId}/lines`, body); $('ln-dlg').close() } catch (err) { fail(err) }
    })
  })
  $('ln-del').addEventListener('click', async () => { try { await call('DELETE', 'api/lines/' + lineId); $('ln-dlg').close() } catch (err) { fail(err) } })
  $('ln-list').addEventListener('change', async (e) => {
    if (!e.target.matches('.switch')) return
    const row = e.target.closest('.mp-line'), on = e.target.checked; row.classList.toggle('is-off', !on)
    try { await call('PATCH', 'api/lines/' + row.dataset.id, { on }) } catch (err) { e.target.checked = !on; row.classList.toggle('is-off', on); fail(err) }
  })

  // порядок: строка идёт ровно за указателем, соседи отъезжают переходом; DOM меняется один раз — после отпускания
  let dragging = false
  $('ln-list').addEventListener('pointerdown', (e) => {
    const grip = e.target.closest('.mp-grip'); if (!grip || dragging || e.button) return
    const row = grip.closest('.mp-line'), list = row.parentElement, rows = [...list.children], i0 = rows.indexOf(row)
    if (rows.length < 2) return
    e.preventDefault(); try { grip.setPointerCapture(e.pointerId) } catch (err) {}
    rows.forEach((r) => r.getAnimations().forEach((x) => x.finish()))
    const top = rows.map((r) => r.offsetTop), h = rows.map((r) => r.offsetHeight), H = h[i0], last = rows.length - 1
    const lo = top[0] - top[i0], hi = top[last] + h[last] - top[i0] - H, y0 = e.clientY
    let to = i0, dy = 0; dragging = true
    list.classList.add('mp-sorting'); row.classList.add('mp-drag')
    const move = (ev) => {
      dy = Math.min(hi, Math.max(lo, ev.clientY - y0)); row.style.transform = `translateY(${dy}px)`
      const y = top[i0] + dy; to = i0   // сосед уступает, когда край строки прошёл его середину
      rows.forEach((r, j) => {
        if (j === i0) return
        const c = top[j] + h[j] / 2, sh = j < i0 && y < c ? H : j > i0 && y + H > c ? -H : 0
        if (sh > 0) to = Math.min(to, j); if (sh < 0) to = Math.max(to, j)
        r.style.transform = sh ? `translateY(${sh}px)` : ''
      })
    }
    const up = () => {
      grip.removeEventListener('pointermove', move); grip.removeEventListener('pointerup', up); grip.removeEventListener('pointercancel', up)
      const slot = (to > i0 ? top[to] + h[to] - H : top[to]) - top[i0]
      const done = () => {
        rows.forEach((r) => { r.style.transition = 'none'; r.style.transform = '' })
        list.insertBefore(row, to > i0 ? rows[to].nextSibling : rows[to])
        list.offsetHeight; rows.forEach((r) => { r.style.transition = '' })
        row.classList.remove('mp-drag'); list.classList.remove('mp-sorting'); dragging = false
        if (to === i0) return
        const ids = [...list.children].map((r) => Number(r.dataset.id)), k = kit()
        k.lines.sort((x, y) => ids.indexOf(x.id) - ids.indexOf(y.id)); list._html = k.lines.map(lineRow).join('')
        call('POST', `api/kits/${kitId}/order`, { ids }).catch((err) => { fail(err); list._html = ''; A.refresh?.() })
      }
      const a = row.animate([{ transform: `translateY(${dy}px)` }, { transform: `translateY(${slot}px)` }], { duration: 180, easing: 'cubic-bezier(.2,.8,.2,1)' })
      row.style.transform = `translateY(${slot}px)`; a.onfinish = a.oncancel = done
    }
    grip.addEventListener('pointermove', move); grip.addEventListener('pointerup', up); grip.addEventListener('pointercancel', up)
  })

  // ---------- набор в карточке человека и в окне нового ----------
  function fillKit(sel, value) {
    const ks = S()?.kits || []
    document.querySelectorAll('.mp-kit-f').forEach((f) => { f.hidden = ks.length < 2 })
    setSelect(sel, ks.map((k) => `<option value="${k.id}">${esc(k.name)}</option>`).join(''), value ?? ks.find((k) => k.is_default)?.id ?? '')
  }
  window.mpKits = { fill: fillKit }
  document.querySelectorAll('[data-open="mp-add"]').forEach((b) => b.addEventListener('click', () => { const f = $('mp-add-form'); fillKit(f.kit); window.mpExits?.fill(f.exit, f.exit_fail, 0, 'direct', 'С адреса сервера') }))

  function paint() {
    const s = S(); if (!s) return
    if (A.demo()) demoSeed(s)
    if (!s.kits) return   // сервер старой версии
    paintNodes(); if (page === 'subs' || !kitId) paintSubs()
  }
  document.addEventListener('mp-state', paint)
  paint()
})()
