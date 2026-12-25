// Copyright (c) 2026 OpenROS contributors
// SPDX-License-Identifier: MIT
// https://github.com/PawanOsman/OpenROS
// The menu on the left, the search over all windows, and the icons, drawn for OpenROS on a 24 by 24 grid.
'use strict'

const Menu = (() => {
  const ICONS = {
    'Quick Set':'M13 2 5 14h6l-1 8 9-13h-6z', WiFi:'M3 9a13 13 0 0 1 18 0M6 13a8.5 8.5 0 0 1 12 0M9 16.5a4 4 0 0 1 6 0M12 20h.01',
    Wireless:'M12 13v8M8 21h8M12 13h.01M8.5 16a5 5 0 0 1 0-7M15.5 9a5 5 0 0 1 0 7M5.5 18.5a9 9 0 0 1 0-12M18.5 6.5a9 9 0 0 1 0 12',
    Interfaces:'M4 5h16v11H4zM8 16v3h8v-3M8 9v3M11 9v3M14 9v3', WireGuard:'M12 3l7 3v5c0 5-3 8-7 10-4-2-7-5-7-10V6zM9 12l2 2 4-4',
    Bridge:'M3 17V8M21 17V8M3 12c5 0 5-4 9-4s4 4 9 4M3 17h18', PPP:'M7 8h4v8H7zM13 8h4v8h-4zM2 12h5M17 12h5', Switch:'M3 8h18v8H3zM7 12h.01M11 12h.01M15 12h2',
    Mesh:'M12 4v6M12 14l-6 5M12 14l6 5M12 2h.01M12 12h.01M5 20h.01M19 20h.01M6 19h12', IP:'M4 6v12M9 18V6h4a3.5 3.5 0 0 1 0 7H9M18 18h.01',
    IPv6:'M4 7v10M8 17V7h2.5a2.5 2.5 0 0 1 0 5H8M20 8c-3 0-5 3-5 6a2.5 2.5 0 1 0 5 0 2.5 2.5 0 0 0-5 0', MPLS:'M4 7l8-4 8 4-8 4zM4 12l8 4 8-4M4 17l8 4 8-4',
    OpenFlow:'M4 6h7a4 4 0 0 1 4 4v8M15 18l-3-3M15 18l3-3M4 18h4', Routing:'M6 20V10a4 4 0 0 1 4-4h9M19 6l-3-3M19 6l-3 3M6 14h6a4 4 0 0 1 4 4v2',
    System:'M12 9a3 3 0 1 0 0 6 3 3 0 0 0 0-6M12 2v4M12 18v4M2 12h4M18 12h4M5 5l3 3M16 16l3 3M19 5l-3 3M8 16l-3 3', Queues:'M4 5h16M4 10h11M4 15h7M4 20h4',
    Dot1X:'M8 11V8a4 4 0 0 1 8 0v3M6 11h12v9H6zM12 15v2', Files:'M3 6h6l2 2h10v11H3z', Log:'M5 3h10l4 4v14H5zM9 11h6M9 15h6',
    'New Terminal':'M3 5h18v14H3zM7 9l3 3-3 3M13 15h4', RADIUS:'M12 4a4 4 0 1 0 0 8 4 4 0 0 0 0-8M5 21c0-5 3-7 7-7s7 2 7 7', TR069:'M4 5h16v10H4zM9 20h6M12 15v5M9 10l2 2 4-4',
    'User Manager':'M9 5a3.5 3.5 0 1 0 0 7 3.5 3.5 0 0 0 0-7M2 20c0-4 3-6 7-6s7 2 7 6M16 6a3 3 0 0 1 0 6M18 14c3 .7 4 2.7 4 6', IoT:'M12 10h.01M8 14a5.5 5.5 0 0 1 0-8M16 6a5.5 5.5 0 0 1 0 8M12 12v9',
    Tools:'M14 6a4 4 0 0 1 5-3l-3 3 2 2 3-3a4 4 0 0 1-5 5L8 18l-2-2zM4 20h.01', Dude:'M12 3v5M5 16l7-8 7 8M3 16h4v4H3zM10 16h4v4h-4zM17 16h4v4h-4z',
    Container:'M3 8l9-5 9 5v8l-9 5-9-5zM3 8l9 5 9-5M12 13v8', App:'M4 4h6v6H4zM14 4h6v6h-6zM4 14h6v6H4zM14 14h6v6h-6z', Partition:'M4 5h16v14H4zM12 5v14',
    LCD:'M3 5h18v12H3zM9 21h6M12 17v4', Search:'M11 4a7 7 0 1 0 0 14 7 7 0 0 0 0-14M16 16l5 5', 'Make Supout.rif':'M12 3v11M8 10l4 4 4-4M4 17v3h16v-3', About:'M12 3a9 9 0 1 0 0 18 9 9 0 0 0 0-18M12 8h.01M12 11v6'
  }
  // Signs on buttons and headings.
  const SIGNS = {
    left:'M15 5l-7 7 7 7', right:'M9 5l7 7-7 7', menu:'M4 7h16M4 12h16M4 17h16', undo:'M9 6L4 11l5 5M4 11h10a6 6 0 0 1 6 6v1', redo:'M15 6l5 5-5 5M20 11H10a6 6 0 0 0-6 6v1',
    more:'M12 5h.01M12 12h.01M12 19h.01', wand:'M4 20L15 9M17 3v4M15 5h4M20 11v3M18.5 12.5h3M9 3v3M7.5 4.5h3', sliders:'M6 4v8M6 16v4M12 4v3M12 11v9M18 4v10M18 18v2M4 14h4M10 9h4M16 16h4',
    prompt:'M3 5h18v14H3zM7 9l3 3-3 3M13 15h4', add:'M10 5H4v14h16v-7M17 3v8M13 7h8', play:'M8 5l11 7-11 7z', pause:'M8 5v14M16 5v14', close:'M6 6l12 12M18 6L6 18', move:'M12 3v18M8 7l4-4 4 4M8 17l4 4 4-4',
    bolt:'M13 2L5 14h6l-1 8 9-13h-6z', gear:'M12 3l8 4.5v9L12 21l-8-4.5v-9zM12 9a3 3 0 1 0 0 6 3 3 0 0 0 0-6', pin:'M9 3h6l-1 6 4 4H6l4-4zM12 13v8', wide:'M9 6l-6 6 6 6M15 6l6 6-6 6', narrow:'M3 6l6 6-6 6M21 6l-6 6 6 6',
    help:'M12 3a9 9 0 1 0 0 18 9 9 0 0 0 0-18M9.5 9.5a2.5 2.5 0 1 1 3.5 2.3c-.700.4-1 .9-1 1.7M12 17h.01', leave:'M14 4H5v16h9M10 12h11M17 8l4 4-4 4', moon:'M20 14a8 8 0 1 1-10-10 7 7 0 0 0 10 10',
    key:'M8 11a4 4 0 1 0 0 8 4 4 0 0 0 0-8M11 12L20 3M17 6l3 3M14 9l2 2', power:'M12 3v8M7 6a8 8 0 1 0 10 0', info:'M12 3a9 9 0 1 0 0 18 9 9 0 0 0 0-18M12 8h.01M12 11v6'
  }
  const shape = (d, size = 18) => el('svg', { viewBox:'0 0 24 24', width:size, height:size, 'aria-hidden':'true', class:'icon' }, el('path', { d }))
  const icon = name => shape(ICONS[name] || 'M5 5h14v14H5z')
  const sign = (name, size) => shape(SIGNS[name], size)
  // Windows with a button of their own at the top.
  const APART = new Set(['Quick Set', 'New Terminal'])
  let root, items = [], index = []

  /** One entry: a window, or a group whose windows open beside it. */
  function link(entry, group) {
    const a = el('a', { href:App.address(entry.window), title:group ? undefined : entry.name, click:fold }, group ? null : icon(entry.name), el('span', { text:entry.name }))
    items.push({ a, entry, group })
    return a
  }
  function build(place) {
    root = place
    items = []
    const entries = Model.menu().filter(x => !APART.has(x.name))
    root.replaceChildren(el('ul', {}, el('li', {}, press([icon('Search'), el('span', { text:'Search' })], search, 'entry')), entries.map(entry => {
      if (!entry.items) return el('li', {}, link(entry))
      const panel = el('ul', { class:'fly' }, entry.items.map(x => el('li', {}, link(x, entry))))
      const head = press([icon(entry.name), el('span', { text:entry.name }), sign('right', 12)], () => show(head.getAttribute('aria-expanded') !== 'true' && box), 'entry', { 'aria-expanded':'false', title:entry.name })
      const box = entry.box = el('li', { class:'group' }, head, panel)
      panel.style.setProperty('--rows', Math.min(10, entry.items.length))
      return box
    })))
    root.addEventListener('keydown', walkKeys)
    document.addEventListener('click', e => { if (!e.target.closest('#nav .group')) fold() })
    index = []
    for (const top of Model.menu()) for (const x of top.items || [top]) {
      if (APART.has(x.name)) continue
      const pages = Model.tabs(x.window).filter(t => t.type !== 'alias')
      for (const page of pages.length ? pages : [null]) {
        const name = page && pages.length > 1 ? Model.title(page) : ''
        index.push({ path:[top.items ? top.name : '', x.name, name].filter(Boolean), icon:top.name, href:App.address(x.window, name ? page : null) })
      }
    }
  }
  /** Open the windows of one group beside the menu, or none. */
  function show(box) {
    for (const x of root.querySelectorAll('.group')) {
      x.classList.toggle('open', x === box)
      x.firstChild.setAttribute('aria-expanded', String(x === box))
    }
    if (!box) return
    const at = box.getBoundingClientRect(), panel = box.lastChild
    panel.style.setProperty('left', at.right + 'px')
    panel.style.setProperty('top', Math.max(4, Math.min(at.top, innerHeight - panel.offsetHeight - 6)) + 'px')
  }
  const fold = () => root && show(null)
  function walkKeys(e) {
    if (e.key === 'Escape') { const box = e.target.closest('.group.open'); if (box) { fold(); box.firstChild.focus() } }
    if (!['ArrowDown', 'ArrowUp'].includes(e.key)) return
    const list = [...root.querySelectorAll('a,button')].filter(x => x.offsetParent !== null), at = list.indexOf(e.target)
    if (at < 0) return
    e.preventDefault()
    list[(at + (e.key === 'ArrowDown' ? 1 : list.length - 1)) % list.length].focus()
  }
  function mark(window) {
    for (const box of root.querySelectorAll('.group')) box.classList.remove('current')
    for (const x of items) {
      const on = x.entry.window === window
      on ? x.a.setAttribute('aria-current', 'page') : x.a.removeAttribute('aria-current')
      if (on && x.group) x.group.box.classList.add('current')
    }
  }

  // ---- pinned pages and the search ----
  const pinned = () => store.get('pins', [])
  const isPinned = href => pinned().includes(href)
  function pin(href) { store.set('pins', isPinned(href) ? pinned().filter(x => x !== href) : [...pinned(), href]) }
  /** A window over the page that finds windows and tabs by any of their words. */
  function search() {
    fold()
    const input = el('input', { type:'search', placeholder:'Search configuration', 'aria-label':'Search configuration', autocomplete:'off', spellcheck:'false' })
    const list = el('ul', { class:'found' }), head = el('p', { class:'caption' })
    const box = el('dialog', { class:'finder', 'aria-label':'Search', close:() => box.remove(), click:e => { if (e.target === box) box.close() } },
      el('div', { class:'ask' }, icon('Search'), input, press(sign('close', 12), () => box.close(), 'tool', { 'aria-label':'Close' })), head, list)
    let at = 0
    const choose = n => {
      const rows = [...list.children]
      at = rows.length ? (n + rows.length) % rows.length : 0
      rows.forEach((x, i) => x.classList.toggle('on', i === at))
      if (rows[at]) rows[at].scrollIntoView({ block:'nearest' })
    }
    const draw = () => {
      const words = input.value.toLowerCase().split(/\s+/).filter(Boolean), pins = pinned()
      const rank = x => { const last = x.path[x.path.length - 1].toLowerCase(); return words.length && last.startsWith(words[0]) ? 0 : 1 }
      const hits = words.length ? index.filter(x => words.every(w => x.path.join(' ').toLowerCase().includes(w))).sort((a, b) => rank(a) - rank(b)) : index.filter(x => pins.includes(x.href))
      head.textContent = words.length ? hits.length ? 'Search results' : 'Nothing found' : hits.length ? 'Pinned' : ''
      head.hidden = !head.textContent
      list.replaceChildren(...hits.map(x => {
        const flag = press(sign('pin', 12), () => { pin(x.href); draw(); App.pins() }, 'tool pin', { 'aria-label':'Pin ' + x.path.join(' '), 'aria-pressed':String(pins.includes(x.href)) })
        return el('li', {}, el('a', { href:x.href, click:() => box.close() }, icon(x.icon), el('span', {}, x.path.flatMap((part, i) => [i ? el('i', { text:' › ' }) : null, ...bold(part, words)]))), flag)
      }))
      choose(0)
    }
    input.addEventListener('input', draw)
    box.addEventListener('keydown', e => {
      if (e.key === 'ArrowDown' || e.key === 'ArrowUp') { e.preventDefault(); choose(at + (e.key === 'ArrowDown' ? 1 : -1)) }
      if (e.key === 'Enter' && e.target === input && list.children[at]) { e.preventDefault(); list.children[at].firstChild.click() }
    })
    document.body.append(box)
    box.showModal()
    draw()
    input.focus()
  }
  /** Text with the parts that match in bold. */
  function bold(text, words) {
    const low = text.toLowerCase(), word = words.find(w => low.includes(w))
    if (!word) return [text]
    const at = low.indexOf(word)
    return [text.slice(0, at), el('b', { text:text.slice(at, at + word.length) }), text.slice(at + word.length)]
  }
  return { build, mark, search, fold, pin, isPinned, shape, icon, sign, get index() { return index } }
})()
