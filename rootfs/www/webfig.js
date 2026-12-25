// Copyright (c) 2026 OpenROS contributors
// SPDX-License-Identifier: MIT
// https://github.com/PawanOsman/OpenROS
// The page itself: addresses, the header, Safe Mode, themes and signing in and out.
'use strict'

const App = (() => {
  const $ = id => document.getElementById(id)
  const VIEWS = { map:TableView, item:SettingsView, query:RunView, action:RunView, doit:DoView, setup:SetupView, termopen:TerminalView }
  let view = null, route = {}, preset = {}, forced = false, state = {}, stateTimer, own = 0

  // ---- addresses: #Group:Window.Tab.item, where item is "new" or the number of a row ----
  const slug = text => text.replace(/[ .]/g, '_')
  const TERMINAL = 'New Terminal'
  function address(window, page, item) {
    if (Model.label(window) === TERMINAL) return '#Terminal'
    let out = (window.group ? slug(window.group) + ':' : '') + slug(Model.label(window))
    if (page || item) {
      const name = page ? Model.title(page) : ''
      out += '.' + (page && (!name || Model.findTab(window, name) !== page) ? '~' + window.c.map(Model.extend).indexOf(page) : slug(name))
    }
    if (item) out += '.' + item
    return '#' + encodeURI(out)
  }
  function read() {
    let text
    try { text = decodeURIComponent(location.hash.slice(1)) } catch { text = '' }
    if (text === 'Terminal') text = slug(TERMINAL)
    const at = text.indexOf(':'), group = at < 0 ? '' : text.slice(0, at), [name, tab, item] = text.slice(at + 1).split('.')
    const same = Model.windows.filter(w => slug(Model.label(w)) === name && slug(w.group || '') === group)
    const window = name && (same.find(w => !w.nonpublic) || same[0])
    if (!window) return null
    const all = window.c.map(Model.extend), tabs = Model.tabs(window)
    const page = tab ? tab[0] === '~' ? all[+tab.slice(1)] : tabs.find(t => slug(Model.title(t)) === tab) || all.find(t => slug(Model.title(t)) === tab || slug(t.name || '') === tab)
      : window.selector ? choice(window) : main(window)
    return { window, page:page || main(window), item:item || '' }
  }
  const main = window => { const tabs = Model.tabs(window); return tabs.find(t => t.type !== 'alias') || tabs[0] }
  const choice = window => Model.tabs(window).find(t => Model.title(t) === store.get('mode', '')) || Model.tabs(window)[0]
  /**
   * The tabs of a window, and by page what stands beside it: settings and commands follow the table they belong to.
   * A window that opens with settings has no tabs, and lists all its other pages beside them.
   */
  function parts(window) {
    const bar = [], beside = new Map(), first = main(window)
    if (window.selector || !first) return { bar, beside }
    let owner = first
    for (const t of Model.tabs(window)) {
      if (first.type === 'map' ? t.type === 'map' : t === first) {
        if (t.type === 'map') bar.push(t)
        beside.set(owner = t, [])
      } else if (beside.has(owner)) beside.get(owner).push(t)
    }
    return { bar, beside }
  }
  const near = page => page.window && parts(page.window).beside.get(page) || []
  /** Links to the settings that belong to a page. */
  const beside = page => near(page).filter(t => ['map', 'item'].includes(t.type)).map(t => [Model.title(t), address(page.window, t)])
  /** Pages that run a command, for the actions of a page. */
  const jobs = page => near(page).filter(t => !['map', 'item', 'alias', 'termopen'].includes(t.type)).map(t => [Model.title(t), () => go(t)])
  /** Whether a page stands beside another one, and so closes to it. */
  const second = page => !!page.window && !page.window.selector && main(page.window) !== page && !parts(page.window).beside.has(page)
  function go(page, item = '', more = {}) {
    preset = more
    const next = address(page.window, page, item)
    // The form of a new item is not a place to come back to once the item exists.
    if (route.item && route.item === 'new' && route.page && item) { forced = true; location.replace(next) } else if (location.hash === next) open(true)
    else { own++; location.hash = next }
  }
  function take() {
    const value = preset
    preset = {}
    return value
  }
  /** Leave a form or a command: to its table, or to where it was opened. */
  function up() {
    if (route.item && !route.page.hide && route.page.type === 'map') { location.hash = address(route.window, route.page) }
    else if (own > 0) { own--; history.back() } else if (route.page !== main(route.window)) location.hash = address(route.window)
    else location.hash = store.get('before', '') || home()
  }

  /** Where the page starts: Quick Set, or the first window there is. */
  function home() {
    const top = Model.menu(), quick = top.find(x => x.name === 'Quick Set')
    const first = quick ? quick.window : Model.find('', 'Interfaces') || (top[0].window || top[0].items[0].window)
    return address(first)
  }
  async function open(again) {
    const next = read()
    if (!next) return location.replace(home())
    if (view && !forced && !again && view.dirty()) {
      const wanted = location.hash
      history.pushState(null, '', route.hash)
      if (!await confirmed('Leave this form without saving the changes?', 'Discard changes', 'danger')) return
      forced = true
      location.hash = wanted
      return
    }
    forced = false
    if (next.page && next.page.type === 'doit' && !(next.page.c || []).some(Model.isField)) {
      // A command without values asks its question over the page that is open.
      if (!view) history.replaceState(null, '', home())
      else history.replaceState(null, '', route.hash)
      if (!view) await open(true)
      return DoView.ask(next.page)
    }
    if (view) view.stop()
    route = { ...next, hash:location.hash }
    const { window, page, item } = route
    document.body.classList.remove('open')
    Menu.mark(window)
    Menu.fold()
    const mode = Model.label(window) === 'Quick Set' && !window.group ? 'quick' : Model.label(window) === TERMINAL ? 'terminal' : 'advanced'
    document.body.dataset.mode = mode
    if (mode === 'advanced') store.set('last', location.hash)
    for (const a of $('modes').children) a.dataset.mode === mode ? a.setAttribute('aria-current', 'page') : a.removeAttribute('aria-current')
    $('modes').children[1].href = store.get('last', '') || address(Model.find('', 'Interfaces') || window)
    if (page && page.type === 'alias') {
      const target = Model.find(page.group, page.open), tab = target && (Model.findTab(target, page.tab) || Model.tabs(target)[0])
      if (tab) preset = { values:prepare(page, tab, null, Context.on(page)), start:!!page.autostart }
      heading()
      view = tab ? show(tab, '') : null
    } else {
      heading()
      view = page ? show(page, item) : null
    }
    $('view').replaceChildren(view ? view.el : el('p', { class:'hint', text:'This window has nothing to show on this router.' }))
    $('main').scrollTop = 0
  }
  function show(page, item) {
    const Kind = page.type === 'map' && item ? RowView : VIEWS[page.type]
    if (!Kind) return null
    try { return new Kind(page, item) } catch (error) {
      Notice.error(error)
      return null
    }
  }
  /** The line above a page: the window and its tabs for a table, the kind and the name of the item for a form. */
  function heading(kind = '', name = '') {
    const { window, page, item } = route, own = window.title || Model.label(window), table = page && page.type === 'map' && !item && !kind
    const single = kind || (table || !page ? own : Model.title(page) || own)
    const sign = Menu.icon(window.group || Model.label(window)), here = address(window, page && !page.hide ? page : null)
    const flag = press(Menu.sign('pin', 12), () => { Menu.pin(here); pins() }, 'tool pin', { id:'pin', 'aria-label':'Pin this page to the search', 'aria-pressed':String(Menu.isPinned(here)), 'data-href':here })
    let bar
    if (table) {
      const { bar:tabs } = parts(window), list = tabs.includes(page) ? tabs : []
      const select = el('select', { class:'tabpick', 'aria-label':'Tabs', change:() => { location.hash = address(window, list[select.selectedIndex]) } }, list.map(t => el('option', { text:Model.title(t) || own })))
      select.selectedIndex = list.indexOf(page)
      bar = el('div', { class:'titlebar' }, sign, el('h1', { text:own }), el('nav', { id:'tabs', 'aria-label':'Tabs' },
        list.map(t => el('a', { href:address(window, t), 'aria-current':t === page ? 'page' : null }, Model.title(t) || own))), list.length ? select : null, el('span', { class:'gap' }), flag)
    } else {
      const wide = press(Menu.sign(document.body.classList.contains('wide') ? 'narrow' : 'wide', 14), () => {
        store.set('wide', document.body.classList.toggle('wide'))
        wide.replaceChildren(Menu.sign(document.body.classList.contains('wide') ? 'narrow' : 'wide', 14))
      }, 'tool', { 'aria-label':'Use the whole width' })
      const modes = window.selector ? Model.tabs(window) : []
      const select = modes.length > 1 ? el('select', { 'aria-label':'Kind of router', change:() => { store.set('mode', select.value); go(modes[select.selectedIndex]) } }, modes.map(t => el('option', { text:Model.title(t), value:Model.title(t) }))) : null
      if (select) select.value = Model.title(page)
      bar = el('div', { class:'crumbs' }, sign, el('h1', { text:window.selector ? own : single }), select || (window.selector ? el('span', { class:'item', text:Model.title(page) }) : null),
        name ? el('span', { class:'item', text:name }) : null, el('span', { class:'gap' }), item || route.page !== page ? null : flag, document.body.dataset.mode === 'terminal' ? null : wide)
    }
    $('head').replaceChildren(document.body.dataset.mode === 'terminal' ? '' : bar)
    const now = $('head').querySelector('#tabs [aria-current]')
    if (now) now.parentNode.scrollLeft = now.offsetLeft - now.parentNode.offsetLeft - 80
    document.title = (state.identity || Model.system.identity) + ' - ' + single + (name ? ' <' + name + '>' : '') + ' at ' + Model.system.user + '@' + location.host + ' - OpenROS v' + Model.system.version
  }
  function pins() {
    const flag = $('pin')
    if (flag) flag.setAttribute('aria-pressed', String(Menu.isPinned(flag.dataset.href)))
  }

  // ---- buttons that open another window with values of the row ----
  function follow(n, row, context) {
    const window = Model.find(n.group, n.open)
    const page = window && (Model.findTab(window, n.tab) || Model.tabs(window)[0])
    if (!page) throw new Error('This router has no window for that')
    go(page, page.type === 'map' ? 'new' : '', { values:prepare(n, page, row, context), start:!!n.autostart })
  }
  function prepare(n, page, row, context) {
    const values = {}
    for (const link of n.link || []) {
      const to = Model.slot(page, link.dst)
      if (!to) continue
      const from = link.src ? Model.slot(context.page, link.src) : null
      if (link.conv === 'put') Values.put(to, link.bool !== undefined ? !!link.bool : link.val, values, context)
      else if (from) carry(from, to, row || {}, values, context)
      else if (row && row[ID] !== undefined) identify(to, row[ID], values, context)
    }
    return values
  }
  /** Copy a value into a field that may have another type. */
  function carry(from, to, row, values, context) {
    if (from.type === to.type && from.id === to.id) return void Object.assign(values, Fields.part(from, row, context))
    let v = Values.get(from, row, context), n = from
    while (v !== undefined && ['opt', 'not'].includes(n.type) && Values.kids(n).length) { v = n.type === 'not' ? v.v : v; n = Values.first(n) }
    if (v !== undefined && n.type === 'union') { n = n.c[v.i]; v = v.v }
    if (v !== undefined && Values.isList(n)) {
      const one = Values.item(n)
      v = v.length ? Values.get(one, v[0], context) : undefined
      n = one
    }
    if (v === undefined) return
    if (typeof v === 'number' && n.values && n.values.type === 'dynamic') return identify(to, v, values, context)
    try { Values.put(to, Values.parse(to, Values.show(n, v, context, row), context, values), values, context) } catch { /* The field stays empty and can be filled by hand. */ }
  }
  function identify(to, id, values, context) {
    if (to.type === 'union') {
      const i = to.c.findIndex(x => x.values || /number|enm/.test(x.type))
      return Values.put(to, { i:Math.max(0, i), v:id }, values, context)
    }
    if (to.type === 'opt' || to.type === 'not') {
      if (to.id) values[to.id] = to.type === 'opt' && !to.inv
      return identify(Values.first(to), id, values, context)
    }
    if (Values.isList(to)) return Values.put(to, [{ [to.id[0].toLowerCase() + '0']:id }], values, context)
    if (to.type === 'addr') return Values.put(to, { [ADDRESS.family]:9, [ADDRESS.link]:id }, values, context)
    Values.put(to, id, values, context)
  }

  // ---- header ----
  async function refresh() {
    clearTimeout(stateTimer)
    try {
      state = await Api.send('GET', 'state')
      $('offline').hidden = true
      $('identity').textContent = state.identity
      speed(performance.now())
      safe()
      steps()
    } catch (error) {
      if (error.status === 401) return expired()
      $('offline').hidden = false
      $('offline').textContent = error.offline ? 'The router does not answer. Trying again…' : error.message
    }
    // A page in the background still reports, so that its Safe Mode stays.
    stateTimer = setTimeout(refresh, document.hidden ? 45000 : 3000)
  }
  /** Bits per second of the interface this page comes through, from two readings of its counters. */
  let was
  function speed(at) {
    const now = state.traffic
    if (was && now && at > was.at) for (const [i, name] of ['Tx', 'Rx'].entries()) {
      const rate = Math.max(0, now[i] - was.now[i]) * 8000 / (at - was.at)
      $(name.toLowerCase()).textContent = name + ': ' + (rate < 10000 ? Math.round(rate) + ' bps' : Values.rate(rate))
    }
    if (now) was = { now, at }
  }
  function steps() {
    for (const [word, name] of [['undo', 'Undo'], ['redo', 'Redo']]) {
      const b = $(word)
      b.disabled = !state[word]
      b.title = state[word] ? name + ': ' + state[word] : 'Nothing to ' + word
    }
  }
  async function step(word) {
    try {
      const what = state[word]
      state = { ...state, ...await Api.send('POST', 'history', { do:word }) }
      steps()
      Names.stale()
      Notice.show((word === 'undo' ? 'Undone: ' : 'Done again: ') + what)
      if (view && view.now) view.now()
    } catch (error) { Notice.error(error) }
  }
  function safe() {
    const b = $('safe')
    b.setAttribute('aria-checked', String(state.safe === 'mine'))
    b.classList.toggle('taken', state.safe === 'other')
    b.title = { mine:'Changes are undone if the connection is lost. Click to keep or undo them.', other:'Another session has Safe Mode, and undoes all changes if its connection is lost. Click to take it over.' }[state.safe] || 'Undo all changes if the connection is lost'
  }
  async function toggleSafe() {
    let what = 'take'
    if (state.safe === 'mine') {
      what = await dialog('Safe Mode', el('p', { text:'Keep the changes made in Safe Mode, or undo all of them?' }), [['Cancel', undefined, 'second'], ['Undo changes', 'rollback', 'danger'], ['Keep changes', 'commit', 'primary']])
      if (!what) return
    } else if (state.safe === 'other') {
      const who = state.holder ? state.holder.user + ' has Safe Mode over ' + state.holder.owner : 'Another session has Safe Mode'
      what = await dialog('Safe Mode', el('p', { text:who + '. Take it over, and keep the changes made since then or undo them?' }), [['Cancel', undefined, 'second'], ['Undo changes', 'unroll', 'danger'], ['Keep changes', 'release', 'primary']])
      if (!what) return
    }
    try {
      state = { ...state, ...await Api.send('POST', 'safe-mode', { do:what }) }
      safe()
      steps()
      Names.stale()
      Notice.show({ take:'Safe Mode is on', release:'Safe Mode is on, the earlier changes are kept', unroll:'Safe Mode is on, the earlier changes are undone', commit:'Changes kept', rollback:'Changes undone' }[what])
      if (view && view.now) view.now()
    } catch (error) { Notice.error(error) }
  }
  /** Light as the original, or dark. */
  function theme(value) {
    store.set('theme', value)
    document.documentElement.dataset.theme = value
  }
  /** The list behind the three dots. */
  function extra() {
    const box = $('extra'), row = (sign, text, click) => el('li', {}, press([Menu.sign(sign, 16), el('span', { text })], () => { more(false); click() }, 'entry'))
    const flip = (sign, text, get, set) => {
      const knob = press('', () => { set(!get()); knob.setAttribute('aria-checked', String(get())) }, 'switch', { role:'switch', 'aria-checked':String(get()), 'aria-label':text })
      return el('li', { class:'flip' }, Menu.sign(sign, 16), el('span', { text }), knob)
    }
    const to = (group, name) => { const w = Model.find(group, name); return w && (() => { location.hash = address(w) }) }
    box.replaceChildren(...[
      flip('key', 'Show Passwords', () => Fields.open, value => Fields.reveal(value)), flip('moon', 'Dark Colors', () => store.get('theme', 'light') === 'dark', value => theme(value ? 'dark' : 'light')), el('hr'),
      el('li', {}, el('a', { class:'entry', href:'https://github.com/PawanOsman/OpenROS', target:'_blank', rel:'noreferrer noopener' }, Menu.sign('help', 16), el('span', { text:'Help' }))), el('hr'),
      view && view.grid && row('sliders', 'Columns...', () => pickColumns(view.grid)), to('', 'About') && row('info', 'About', to('', 'About')), to('System', 'Reboot') && row('power', 'Reboot', to('System', 'Reboot')), el('hr'), row('leave', 'Logout', leave)].filter(Boolean))
  }
  function more(on) {
    if (on) extra()
    $('extra').hidden = !on
    $('more').setAttribute('aria-expanded', String(on))
  }
  async function leave() {
    if (state.safe === 'mine' && !await confirmed('Signing out undoes the changes made in Safe Mode. Sign out?', 'Sign out', 'danger')) return
    forced = true
    if (view) view.stop()
    view = null
    state = {}
    clearTimeout(stateTimer)
    await Api.send('DELETE', 'session').catch(() => {})
    location.replace('/webfig/')
  }
  let over = false
  function expired() {
    if (over) return
    over = true
    state = {}
    if (view) view.stop()
    dialog('Signed out', el('p', { text:'This session has ended. Sign in again to go on.' }), [['Sign in', true, 'primary']]).then(() => location.reload())
  }

  async function boot() {
    theme(store.get('theme', 'light') === 'dark' ? 'dark' : 'light')
    document.body.classList.toggle('wide', store.get('wide', true))
    document.body.classList.toggle('slim', store.get('slim', false))
    let data
    try {
      data = await Api.send('GET', 'menu').catch(async error => {
        if (error.status !== 401) throw error
        // The browser may have signed in by itself with a remembered password. That becomes a session here.
        await Api.send('POST', 'session', {})
        return Api.send('GET', 'menu')
      })
    } catch (error) {
      if (error.status === 401 && !sessionStorage.getItem('retry')) {
        sessionStorage.setItem('retry', '1')
        return location.reload()
      }
      $('view').replaceChildren(el('p', { class:'problem', role:'alert', text:error.message }), press('Try again', () => location.reload()))
      return
    }
    sessionStorage.removeItem('retry')
    Model.load(data)
    $('identity').textContent = data.system.identity
    Menu.build($('nav'))
    for (const name of ['undo', 'redo', 'more']) $(name).replaceChildren(Menu.sign(name, 15))
    const slim = () => $('fold').replaceChildren(Menu.sign(matchMedia('(max-width: 991px)').matches ? 'menu' : document.body.classList.contains('slim') ? 'right' : 'left', 14))
    slim()
    matchMedia('(max-width: 991px)').addEventListener('change', slim)
    $('fold').addEventListener('click', () => {
      if (matchMedia('(max-width: 991px)').matches) $('fold').setAttribute('aria-expanded', String(document.body.classList.toggle('open')))
      else { store.set('slim', document.body.classList.toggle('slim')); $('fold').setAttribute('aria-expanded', String(!document.body.classList.contains('slim'))); slim() }
    })
    $('modes').replaceChildren(...[['quick', 'wand', 'Quick Set', Model.find('', 'Quick Set')], ['advanced', 'sliders', 'Advanced', true], ['terminal', 'prompt', 'Terminal', Model.find('', TERMINAL)]]
      .map(([mode, sign, text, window]) => el('a', { 'data-mode':mode, href:window && window !== true ? address(window) : '#', hidden:!window }, Menu.sign(sign, 16), el('span', { text }))))
    $('more').addEventListener('click', e => { e.stopPropagation(); more($('extra').hidden) })
    document.addEventListener('click', e => { if (!e.target.closest('#extra')) more(false) })
    $('shade').addEventListener('click', () => $('fold').click())
    $('safe').addEventListener('click', toggleSafe)
    for (const word of ['undo', 'redo']) $(word).addEventListener('click', () => step(word))
    $('skip').addEventListener('click', e => { e.preventDefault(); $('main').focus() })
    document.addEventListener('keydown', e => {
      if ((e.ctrlKey || e.metaKey) && e.key === 'k' && !e.target.closest('.terminal')) { e.preventDefault(); if (!document.querySelector('dialog[open]')) Menu.search() }
      if (e.key === 'Escape') { more(false); Menu.fold() }
    })
    let drawing = 0
    Names.watch(() => { cancelAnimationFrame(drawing); drawing = requestAnimationFrame(() => { if (view && !view.stopped) view.redraw() }) })
    window.addEventListener('hashchange', () => open())
    window.addEventListener('pagehide', () => { if (view) view.stop() })
    window.addEventListener('beforeunload', e => { if (state.safe === 'mine' || view && view.dirty()) e.preventDefault() })
    addEventListener('resize', () => Menu.fold())
    document.addEventListener('visibilitychange', () => { if (!document.hidden) { refresh(); if (view && view.now) view.now() } })
    refresh()
    open()
  }
  return { address, go, take, up, follow, heading, beside, jobs, second, parts, pins, state:refresh, boot, get view() { return view }, get route() { return route } }
})()

App.boot()
