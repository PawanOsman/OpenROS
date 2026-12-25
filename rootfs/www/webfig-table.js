// Copyright (c) 2026 OpenROS contributors
// SPDX-License-Identifier: MIT
// https://github.com/PawanOsman/OpenROS
// The views a tab can have: a table, the form of one row, settings, a running command, a single command, a setup.
'use strict'

/** Shared by all views: a timer that asks only while the page is visible. */
class View {
  constructor(page) {
    this.page = page
    this.context = Context.on(page)
    this.el = el('div', { class:'view' })
  }
  poll(work, delay) {
    let ready = false
    const step = async () => {
      if (this.stopped) return
      // A page opened in the background is read once, so that it is there when somebody looks at it.
      if (!document.hidden || !ready) {
        try { await work(); ready = true; this.trouble(null) } catch (error) { this.trouble(error) }
      }
      if (!this.stopped) this.timer = setTimeout(step, delay)
    }
    this.now = () => { clearTimeout(this.timer); return step() }
    return step()
  }
  trouble(error) {
    if (!this.banner) (this.column || this.el).prepend(this.banner = el('p', { class:'problem', role:'alert', hidden:true }))
    this.banner.hidden = !error
    if (error) this.banner.textContent = error.message
  }
  stop() { this.stopped = true; clearTimeout(this.timer) }
  dirty() { return false }
  redraw() {}
}

/** The lists beside a page: what can be done here, and the other settings of the window. */
class Side {
  constructor() {
    this.el = el('aside', { class:'side' })
    this.tests = []
  }
  /** actions: [name, work, may be used now]. links: [name, address]. */
  fill(actions, links) {
    this.tests = []
    const act = ([name, work, test]) => {
      const b = press(name, () => { this.fold(); work() }, 'plain')
      if (test) this.tests.push([b, test])
      return b
    }
    const part = (name, sign, rows) => {
      const head = press([Menu.sign(sign, 16), el('span', { text:name })], () => {
        const on = !box.classList.contains('open')
        this.fold()
        box.classList.toggle('open', on)
        head.setAttribute('aria-expanded', String(on))
      }, 'heading', { 'aria-expanded':'false' })
      const box = el('section', {}, head, el('ul', {}, rows.map(x => el('li', {}, x))))
      return box
    }
    this.el.replaceChildren(...[actions.length && part('Actions', 'bolt', actions.map(act)),
      links.length && part('Configuration', 'gear', links.map(([name, href]) => el('a', { href, text:name })))].filter(Boolean))
    this.el.hidden = !this.el.children.length
    this.check()
  }
  check() { for (const [b, test] of this.tests) { const state = test(); b.disabled = !state; b.parentNode.hidden = state === null } }
  fold() { for (const x of this.el.children) { x.classList.remove('open'); x.firstChild.setAttribute('aria-expanded', 'false') } }
}

/** The small pictures in front of the kind of an interface, a file or an action. */
const KINDS = [
  [/^(directory|disk)$/i, 'M3 6h6l2 2h10v11H3z'], [/file$|^(backup|script|package|certificate)/i, 'M6 3h8l4 4v14H6zM9 12h6M9 16h6'],
  [/^ethernet|^ether$/i, 'M4 4h6v6H4zM7 10v4h10v6'], [/bridge/i, 'M5 4v16M19 4v16M5 9h14M5 15h14'], [/^(wifi|wireless|virtual|wds|cap)\b/i, 'M4 10a11 11 0 0 1 16 0M7.5 13.5a6 6 0 0 1 9 0M12 18h.01'],
  [/^accept$/i, 'M4 12l5 5L20 6'], [/^(drop|tarpit|discard)$/i, 'M6 6l12 12M18 6L6 18'], [/^reject$/i, 'M12 4a8 8 0 1 0 0 16 8 8 0 0 0 0-16M6.5 6.5l11 11'],
  [/^(jump|return)$/i, 'M5 5v9h13M14 10l4 4-4 4'], [/^log$/i, 'M5 6h14M5 12h14M5 18h9'], [/^fasttrack/i, 'M4 6l7 6-7 6zM12 6l7 6-7 6z'],
  [/^(mark|set|change|clear|strip)-|^passthrough$/i, 'M4 12h15M13 6l6 6-6 6'], [/nat$|masquerade|redirect|netmap|^same$/i, 'M4 8h15M15 4l4 4-4 4M20 16H5M9 12l-4 4 4 4'], [/^add-/i, 'M4 6h9M4 12h9M4 18h5M17 11v8M13 15h8']
]
const VIRTUAL = 'M8 7a7 7 0 0 0 0 10M16 7a7 7 0 0 1 0 10M12 10a2 2 0 1 0 0 4 2 2 0 0 0 0-4'

/** Rows of messages with sorting, filters and columns to choose. Tables and running commands use it. */
class Grid {
  constructor(page, { select = false, open = null, move = null, notes = false, context = Context.on(page) } = {}) {
    Object.assign(this, { page, select, open, move, notes, context, rows:[], picked:new Set(), folded:new Set(), lines:new Map(), limit:300 })
    const { all, shown } = Model.columns(page)
    this.all = all
    const place = (page.window ? (page.window.group || '') + '/' + Model.label(page.window) : '') + '/' + Model.title(page)
    this.key = 'columns ' + place
    this.wide = 'widths ' + place
    this.names = store.get(this.key, null) || shown
    this.widths = store.get(this.wide, {})
    this.filters = []
    // Rows without an order of their own start sorted by the first column.
    this.numbered = !!move || !!page.ordered
    this.usual = this.numbered || page.logstyle || page.type !== 'map' || !this.columns.length ? null : { name:this.columns[0].name, down:false }
    this.sort = this.usual
    this.head = el('thead')
    this.body = el('tbody')
    this.table = el('table', { class:'grid' }, this.head, this.body)
    this.el = el('div', { class:'scroll', tabindex:'0', role:'region', 'aria-label':Model.title(page) }, this.table)
    this.more = press('Show more rows', () => { this.limit += 1000; this.draw() }, 'soft')
    this.more.hidden = true
    this.pages = new Map()
    this.heads()
  }
  get columns() { return this.names.map(name => this.all.find(x => x.name === name)).filter(Boolean) }
  /** Whether comments stand in a line of their own instead of a column. */
  get above() { return store.get('notes', false) }
  static comment = { name:'\0', title:'Comment', node:{ name:'Comment', type:'string', id:MARKS.comment } }
  /** What is on the screen: the comment, where the table has one, and the chosen columns. */
  get seen() { return this.notes && !this.above ? [Grid.comment, ...this.columns] : this.columns }
  heads() {
    const title = (x, more) => {
      const on = this.sort && this.sort.name === x.name
      const th = el('th', { 'aria-sort':on ? this.sort.down ? 'descending' : 'ascending' : 'none' }, more, press(x.title, () => {
        this.sort = on && this.sort.down ? this.usual && this.usual.name !== x.name ? this.usual : this.usual ? { name:x.name, down:false } : null : { name:x.name, down:!!on }
        this.heads()
        this.draw()
      }, 'plain'), el('i', { class:'grip', pointerdown:e => this.resize(e, x, th) }))
      if (this.widths[x.name]) th.style.setProperty('min-width', this.widths[x.name] + 'px')
      return th
    }
    const mode = () => press('', () => { store.set('notes', !this.above); this.heads(); this.draw() }, 'switch', { role:'switch', 'aria-checked':String(this.above), 'aria-label':'Show comments above the rows', title:'Show comments above the rows' })
    this.head.replaceChildren(el('tr', { contextmenu:e => { e.preventDefault(); pickColumns(this) } }, this.select ? el('th', { class:'pick' }, this.pickAll = el('input', { type:'checkbox', 'aria-label':'Select all rows', change:() => {
      this.picked = new Set(this.pickAll.checked ? this.visible.map(m => m[ID]) : [])
      this.draw()
    } })) : null, el('th', { class:'flags', 'aria-label':'Flags' }), this.numbered ? el('th', { class:'num', text:'#' }) : null,
    this.notes ? this.above ? el('th', { class:'mode' }, mode()) : title(Grid.comment, mode()) : null, this.columns.map(x => title(x))))
    this.lines.clear()
    this.body.replaceChildren()
  }
  resize(e, column, th) {
    e.preventDefault()
    const from = e.clientX, width = th.offsetWidth
    const drag = x => { this.widths[column.name] = Math.max(36, Math.round(width + x.clientX - from)); th.style.setProperty('min-width', this.widths[column.name] + 'px') }
    const end = () => { removeEventListener('pointermove', drag); store.set(this.wide, this.widths); this.heads(); this.draw() }
    addEventListener('pointermove', drag)
    addEventListener('pointerup', end, { once:true })
  }
  setColumns(names) {
    this.names = names
    store.set(this.key, names)
    this.heads()
    this.draw()
  }
  /** The description that fits a row, which can be more specific than the table's. */
  pageOf(m) {
    if (!this.page.typeon) return this.page
    const n = Model.slot(this.page, this.page.typeon), key = n && n.id ? m[n.id] + '/' + Object.keys(m).length : ''
    if (!this.pages.has(key)) this.pages.set(key, Model.pageFor(this.page, m))
    return this.pages.get(key)
  }
  field(column, m) {
    const own = this.pageOf(m)
    if (own === this.page) return column.node
    const n = Model.slot(own, column.label || column.name)
    return n && !/ 2$/.test(column.name) && Model.isField(n) && n.type === column.node.type ? n : column.node
  }
  text(column, m) {
    const n = this.field(column, m)
    if (n.type === 'bool') return Values.get(n, m, this.context) ? 'yes' : Values.get(n, m, this.context) === undefined ? '' : 'no'
    if (n.value) return this.rate(n, m)
    return Values.text(n, m, this.context, true)
  }
  /** Speeds the router does not send, from two readings of a counter. */
  rate(n, m) {
    const source = Model.slot(this.page, n.value), old = this.before && this.before.get(m[ID])
    if (!source || !old || this.span <= 0) return ''
    const now = Number(Values.get(source, m, this.context)), was = Number(Values.get(source, old, this.context))
    return Number.isFinite(now - was) && now >= was ? Values.show(n, (now - was) / this.span, this.context, m) : ''
  }
  sortKey(column, m) {
    const n = this.field(column, m), v = Values.get(n, m, this.context)
    if (v === undefined) return ''
    if (['ipaddr', 'netmask'].includes(n.type)) return Values.order(v)
    if (n.type === 'network' && Array.isArray(v)) return Values.order(v[0])
    if (typeof v === 'number' && !n.values) return Values.signed(n, v)
    return Values.show(n, v, this.context, m)
  }
  set(rows) {
    const at = performance.now()
    if (this.rows.length) {
      this.before = new Map(this.rows.map(m => [m[ID], m]))
      this.span = (at - this.at) / 1000
    }
    this.at = at
    this.rows = rows
    const alive = new Set(rows.map(m => m[ID]))
    for (const id of this.picked) if (!alive.has(id)) this.picked.delete(id)
    this.draw()
  }
  /** Rows in the order of the screen, as [row, depth, has rows below it]. */
  arranged() {
    let list = this.rows.filter(m => (!this.accept || this.accept(m)) && this.filters.every(test => test(m)))
    if (this.sort) {
      const column = this.sort.name === Grid.comment.name ? Grid.comment : this.all.find(x => x.name === this.sort.name), keys = new Map(list.map(m => [m, column ? this.sortKey(column, m) : 0]))
      const compare = (a, b) => typeof a === 'number' && typeof b === 'number' ? a - b : String(a).localeCompare(String(b), undefined, { numeric:true })
      list = [...list].sort((a, b) => compare(keys.get(a), keys.get(b)) * (this.sort.down ? -1 : 1))
    }
    const link = this.page.treeon && Model.slot(this.page, this.page.treeon)
    if (!link || !link.id) return list.map(m => [m, 0, false])
    const byId = new Map(list.map(m => [m[ID], m])), children = new Map(), out = []
    for (const m of list) {
      const up = byId.has(m[link.id]) && m[link.id] !== m[ID] ? m[link.id] : null
      children.set(up, [...(children.get(up) || []), m])
    }
    const add = (up, depth) => (children.get(up) || []).forEach(m => {
      if (depth >= 20) return
      out.push([m, depth, children.has(m[ID])])
      if (!this.folded.has(m[ID])) add(m[ID], depth + 1)
    })
    add(null, 0)
    return out
  }
  draw() {
    const all = this.arranged(), shown = all.slice(0, this.limit), used = new Set()
    this.visible = all.map(x => x[0])
    this.more.hidden = all.length <= this.limit
    const columns = this.seen, above = !this.notes || this.above
    let last = null
    shown.forEach(([m, depth, up], i) => {
      const id = m[ID] ?? 'row' + i
      used.add(id)
      const cells = columns.map(x => this.text(x, m)), flags = Model.flags(this.pageOf(m), m)
      const key = JSON.stringify([cells, flags, depth, up && this.folded.has(id), up, m[MARKS.comment], m[REMARKS], this.picked.has(id), this.moving, this.numbered ? i : 0, m[MARKS.enable]])
      let line = this.lines.get(id)
      if (!line) this.lines.set(id, line = { row:el('tr', { 'data-id':id }), note:el('tr', { class:'note' }) })
      if (line.key !== key) {
        line.key = key
        this.fill(line, m, cells, flags, depth, up, i)
      }
      const place = x => { const at = last ? last.nextSibling : this.body.firstChild; if (at !== x) this.body.insertBefore(x, at); last = x }
      if (above && m[MARKS.comment] || (m[REMARKS] || []).length) place(line.note)
      else line.note.remove()
      place(line.row)
    })
    for (const [id, line] of this.lines) if (!used.has(id)) { line.row.remove(); line.note.remove(); this.lines.delete(id) }
    if (!shown.length && !this.none) this.none = el('tr', { class:'none' }, el('td', { colspan:99 }, this.fresh ? Menu.sign('add', 16) : null, el('b', { text:'No entries to show' }), el('span', { text:'Table has no data' })))
    this.table.classList.toggle('empty', !shown.length)
    if (!shown.length) this.body.append(this.none)
    else if (this.none) this.none.remove()
    if (this.pickAll) {
      this.pickAll.checked = !!this.visible.length && this.visible.every(m => this.picked.has(m[ID]))
      this.pickAll.indeterminate = !this.pickAll.checked && this.picked.size > 0
    }
    if (this.after) this.after()
  }
  /** The picture for a row, from the field the description names. */
  picture(own, m) {
    const n = this.page.iconon && Model.slot(own, this.page.iconon) || Model.slot(own, 'Type')
    if (!n || !(this.page.iconon || this.page.treeon || Model.has(this.page, 'file'))) return null
    const text = Values.text(n, m, this.context), hit = KINDS.find(x => x[0].test(text))
    return hit ? hit[1] : this.page.treeon && text ? VIRTUAL : null
  }
  fill(line, m, cells, flags, depth, up, index) {
    const own = this.pageOf(m), id = m[ID], columns = this.seen, lead = columns[0] === Grid.comment ? 1 : 0
    const pick = this.select ? el('td', { class:'pick' }, el('input', { type:'checkbox', 'aria-label':'Select this row', click:e => {
      e.target.checked ? this.picked.add(id) : this.picked.delete(id)
      this.draw()
    } })) : null
    if (pick) pick.firstChild.checked = this.picked.has(id)
    const color = this.color(own, m), picture = this.picture(own, m)
    const at = this.page.treeon ? lead : Math.max(lead, columns.findIndex(x => x.name === this.page.iconon))
    line.row.className = [m[MARKS.enable] ? 'off' : '', m[MARKS.invalid] ? 'invalid' : '', this.picked.has(id) ? 'picked' : '', this.moving && this.picked.has(id) ? 'moving' : '', this.open ? 'link' : ''].join(' ').trim()
    line.row.replaceChildren(...[pick, el('td', { class:'flags', title:flags.map(x => x[0] + ' - ' + x[1]).join('\n') }, flags.length ? el('b', { text:flags.map(x => x[0]).join('') }) : null),
      this.numbered ? el('td', { class:'num' }, this.move ? Menu.shape('M9 5h.01M15 5h.01M9 12h.01M15 12h.01M9 19h.01M15 19h.01', 10) : null, el('span', { text:String(index) })) : null,
      this.notes && this.above ? el('td') : null,
      ...cells.map((text, i) => {
        const column = columns[i], said = i === lead && this.open ? press(text || '\u00a0', () => this.open(m), 'plain open') : text
        const cell = el('td', { title:text.length > 24 ? text : undefined }, i === lead && this.page.treeon ? up ? press(this.folded.has(id) ? '+' : '−', () => {
          this.folded.has(id) ? this.folded.delete(id) : this.folded.add(id)
          this.draw()
        }, 'plain fold', { 'aria-label':this.folded.has(id) ? 'Show the rows below' : 'Hide the rows below' }) : el('i', { class:'fold' }) : null, picture && i === at ? Menu.shape(picture, 13) : null, said)
        if (i === lead && depth) cell.style.setProperty('padding-left', 6 + depth * 18 + 'px')
        if (color) cell.style.setProperty('color', color)
        if (this.widths[column.name]) cell.style.setProperty('max-width', this.widths[column.name] + 'px')
        return cell
      })].filter(Boolean))
    line.row.onclick = e => {
      if (this.moving) return this.moving.has(id) ? undefined : this.place(e, line.row, id)
      if (this.open && !e.target.closest('button,input,a,.pick') && !String(getSelection())) this.open(m)
    }
    line.row.onpointermove = this.moving ? e => { const low = this.lower(e, line.row); line.row.classList.toggle('under', low); line.row.classList.toggle('over', !low) } : null
    line.row.onpointerleave = () => line.row.classList.remove('under', 'over')
    if (this.move) this.drag(line.row, id)
    line.note.replaceChildren(el('td', { colspan:99 }, (m[REMARKS] || []).map(text => el('div', { class:'said', text })),
      m[MARKS.comment] && (!this.notes || this.above) ? el('div', { text:m[MARKS.comment] }) : null))
  }
  color(page, m) {
    const rules = page.colors || this.page.colors
    if (!rules) return ''
    const at = Model.scope(page, m, this.context), hit = rules.find(x => x.on !== undefined && Model.slot(page, x.on) && at.met(x.on))
    return hit ? 'var(--' + ({ '#ff0000':'bad', '#0000ff':'warn' }[hit.color] || 'quiet') + ')' : ''
  }
  lower(e, row) { const box = row.getBoundingClientRect(); return e.clientY >= box.top + box.height / 2 }
  /** Put the rows that move before or after a row, whichever half was hit. */
  place(e, row, id) {
    const ids = this.moving ? [...this.moving] : [this.dragged]
    let before = id
    if (this.lower(e, row)) {
      const list = this.rows.map(m => m[ID]).filter(x => !ids.includes(x)), next = list[list.indexOf(id) + 1]
      before = next === undefined ? NONE : next
    }
    this.moving = null
    this.dragged = undefined
    this.move(ids, before)
  }
  drag(row, id) {
    row.draggable = !this.sort && !this.moving
    const clear = () => row.classList.remove('under', 'over')
    row.ondragstart = e => { this.dragged = id; e.dataTransfer.effectAllowed = 'move'; e.dataTransfer.setData('text/plain', '') }
    row.ondragover = e => { if (this.dragged !== undefined && this.dragged !== id) { e.preventDefault(); const low = this.lower(e, row); row.classList.toggle('under', low); row.classList.toggle('over', !low) } }
    row.ondragleave = clear
    row.ondrop = e => { e.preventDefault(); clear(); this.place(e, row, id) }
    row.ondragend = () => { this.dragged = undefined }
  }
}

function pickColumns(grid) {
  const boxes = grid.all.map(x => [x.name, el('input', { type:'checkbox' }), x.title])
  boxes.forEach(([name, box]) => { box.checked = grid.names.includes(name) })
  dialog('Columns', el('div', { class:'choices tall' }, boxes.map(([, box, text]) => el('label', {}, box, text))), [
    ['Cancel', undefined, 'danger'], ['Standard columns', () => { grid.widths = {}; store.set(grid.wide, {}); return Model.columns(grid.page).shown }, 'second'], ['OK', () => boxes.filter(x => x[1].checked).map(x => x[0]), 'primary']
  ]).then(names => { if (names && names.length) grid.setColumns(names) })
}

/** One condition on the rows of a table: a column, how to compare, and with what. */
class Condition {
  static KINDS = {
    bool:['is'], address:['is', 'in', 'not in'], number:['is', 'is not', '<', '<=', '>', '>='], text:['is', 'is not', 'contains', 'contains not']
  }
  constructor(grid, fields) {
    this.grid = grid
    this.fields = fields
    this.field = el('select', { 'aria-label':'Column', change:() => this.show() }, fields.map(x => el('option', { text:x.title })))
    this.how = el('select', { 'aria-label':'Comparison' })
    this.box = el('span', { class:'with' })
    this.show()
  }
  get at() { return this.fields[this.field.selectedIndex] }
  show() {
    this.how.replaceChildren(...Condition.KINDS[this.at.kind].map(text => el('option', { text })))
    this.value = this.at.kind === 'bool' ? el('select', { 'aria-label':'Value' }, el('option', { text:'yes' }), el('option', { text:'no' }))
      : el('input', { type:'text', 'aria-label':'Value', autocomplete:'off', spellcheck:'false' })
    this.box.replaceChildren(this.value)
  }
  /** Bits of an address and how many of them count, null for anything else. */
  static bits(text) {
    const [ip, size] = String(text).trim().split('/')
    try {
      if (ip.includes(':')) return [BigInt('0x' + Values.ip6Value(ip.split('%')[0])), 128, size === undefined ? 128 : +size]
      return /^[\d.]+$/.test(ip) ? [BigInt(Values.order(Values.ip4Value(ip))), 32, size === undefined ? 32 : +size] : null
    } catch { return null }
  }
  static inside(text, net) {
    const a = Condition.bits(text), b = Condition.bits(net)
    return !!a && !!b && a[1] === b[1] && a[2] >= b[2] && a[0] >> BigInt(b[1] - b[2]) === b[0] >> BigInt(b[1] - b[2])
  }
  /** The test this line stands for, or null while it has no value. */
  test() {
    const { at, grid } = this, how = this.how.value, wanted = this.value.value.trim(), low = wanted.toLowerCase()
    if (!wanted) return null
    if (at.kind === 'bool') return m => at.on(m) === (wanted === 'yes')
    const text = m => grid.text(at.column, m)
    if (at.kind === 'address') return how === 'is' ? m => text(m) === wanted : m => Condition.inside(text(m), wanted) === (how === 'in')
    if (at.kind === 'text') return m => {
      const own = text(m).toLowerCase(), hit = how.startsWith('is') ? own === low : own.includes(low)
      return hit === !how.endsWith('not')
    }
    let limit = Number(wanted)
    if (Number.isNaN(limit)) try { limit = Number(Values.signed(at.column.node, Values.parse(at.column.node, wanted, grid.context, {}))) } catch { throw new Error('This is no value for ' + at.title) }
    const compare = { is:(a, b) => a === b, 'is not':(a, b) => a !== b, '<':(a, b) => a < b, '<=':(a, b) => a <= b, '>':(a, b) => a > b, '>=':(a, b) => a >= b }[how]
    return m => { const own = grid.sortKey(at.column, m); return own !== '' && compare(Number(own), limit) }
  }
}

class TableView extends View {
  constructor(page, start = {}) {
    super(page)
    const writable = !page.ro
    this.el.classList.add('sheet', 'table')
    this.creatable = Model.creatable(page)
    this.commands = new Commands(page, { row:() => this.chosen()[0] || null, rows:() => this.chosen(), done:() => this.now() })
    const any = type => [page, ...this.creatable].some(t => Model.has(t, type))
    this.canEnable = writable && any('enable')
    this.canRemove = page.removable || writable && this.creatable.length > 0
    const movable = page.ordered && !page.nonmovable && writable
    this.grid = new Grid(page, {
      context:this.context, select:!page.logstyle && (this.canEnable || this.canRemove || this.commands.list('table').length > 0), notes:any('comment'),
      open:page.logstyle ? null : m => App.go(page, String(m[ID])), move:movable ? (ids, before) => this.move(ids, before) : null
    })
    if (page.inherit !== undefined && page.typevalue !== undefined) this.grid.accept = m => Model.fits(page, m)
    this.base = this.grid.accept || null
    this.grid.fresh = this.creatable.length > 0
    this.grid.after = () => this.bar()
    this.count = el('span', { class:'count', role:'status' })
    this.tools = el('div', { class:'tools' })
    this.sieve = el('div', { class:'sieve', hidden:true })
    this.side = new Side()
    this.split = el('div', { class:'split' }, el('div', { class:'rowsbox' }, this.grid.el, this.grid.more), this.side.el)
    this.column = el('div', { class:'plate' }, this.tools, this.sieve, this.split)
    this.el.append(this.column)
    this.make()
    this.special()
    this.poll(() => this.load(), Math.max(1000, page.autorefresh || 5000))
    if (start.find) this.narrow([[start.find]])
  }
  chosen() { return this.grid.rows.filter(m => this.grid.picked.has(m[ID])) }
  async load() { this.grid.set(await Api.list(this.page.path)) }
  redraw() { this.grid.draw() }
  make() {
    const add = this.creatable, page = this.page
    const tool = (sign, name, work, kind) => press([Menu.sign(sign, 13), el('span', { text:name })], () => Promise.resolve(work()).catch(error => Notice.error(error)), 'act ' + kind)
    this.actions = []
    const forRows = (...of) => { const b = tool(...of); this.actions.push(b); return b }
    const parts = []
    if (add.length === 1) parts.push(tool('add', 'New', () => App.go(add[0], 'new'), 'new'))
    else if (add.length > 1) {
      const select = el('select', { 'aria-label':'New', change:() => { const t = add[select.selectedIndex - 1]; select.selectedIndex = 0; if (t) App.go(t, 'new') } }, el('option', { text:'New', disabled:true, hidden:true }), add.map(t => el('option', { text:t.name && t !== page && t.name !== page.name && t.name !== 'Interface' ? t.name : Model.title(t) })))
      parts.push(el('span', { class:'act new' }, Menu.sign('add', 13), el('span', { text:'New' }), select))
    }
    if (this.canEnable) parts.push(forRows('play', 'Enable', () => this.enable(true), 'enable'), forRows('pause', 'Disable', () => this.enable(false), 'disable'))
    if (this.canRemove) parts.push(forRows('close', 'Remove', () => this.remove(), 'remove'))
    if (this.grid.move) parts.push(this.mover = forRows('move', 'Move', () => this.moving(!this.grid.moving), 'move'))
    const knob = press('', () => { this.sieve.hidden = !this.sieve.hidden; knob.setAttribute('aria-checked', String(!this.sieve.hidden)); this.narrow() }, 'switch', { role:'switch', 'aria-checked':'false', 'aria-label':'Filter' })
    parts.push(el('label', { class:'act' }, knob, el('span', { text:'Filter' })), el('span', { class:'gap' }), this.count, this.quick())
    this.tools.append(...parts.filter(Boolean))
    this.knob = knob
    // What can be done here: commands of the table, and of the rows that are chosen.
    const row = n => () => { const list = this.chosen(); return list.length > 0 && this.commands.allowed(n, list[0]) }
    const list = App.second(page) || page.hide ? [['Close', () => App.up()]] : []
    for (const n of this.commands.list('table')) list.push([n.name, () => this.commands.run(n), n.global || n.type === 'contextmenu' ? null : row(n)])
    list.push(...App.jobs(page))
    const file = Model.has(page, 'file')
    if (file) list.push(['Upload...', () => Files.upload().then(() => this.now()).catch(error => Notice.error(error))],
      ['Download', () => Files.download(Model.nameOf(page, this.chosen()[0], this.context)).catch(error => Notice.error(error)), () => this.chosen().length === 1])
    this.side.fill(list, App.beside(page))
    this.bar()
  }
  bar() {
    if (!this.side) return
    const chosen = this.chosen().length
    for (const b of this.actions || []) b.disabled = !chosen
    if (!chosen && this.grid.moving) this.grid.moving = null
    if (this.mover) this.mover.classList.toggle('on', !!this.grid.moving)
    this.side.check()
    const total = this.grid.rows.filter(m => !this.base || this.base(m)).length, seen = this.grid.visible ? this.grid.visible.length : 0
    const shown = this.grid.filters.length || (this.grid.accept || null) !== this.base ? seen + ' of ' + total : total
    this.count.textContent = shown + (total === 1 ? ' item' : ' items')
  }
  /** The choices a table offers beside its count, such as the chain of a rule. */
  quick() {
    const n = (this.page.c || []).find(x => x.type === 'filter')
    if (!n) return null
    const field = n.filteron && Model.slot(this.page, n.filteron)
    const select = el('select', { 'aria-label':'Show' })
    const fill = () => {
      const names = field ? Values.choices(n.values, this.context, {}).filter(x => x[1]) : [], text = JSON.stringify(names)
      if (text === select.shown) return
      select.shown = text
      const at = select.value
      const list = [...(n.conds || []).map(x => ['c' + x.on, x.name]), ...names.map(x => ['v' + x[1], String(x[1])])].sort((a, b) => a[1] < b[1] ? -1 : a[1] > b[1] ? 1 : 0)
      select.replaceChildren(el('option', { value:'', text:'all' }), ...list.map(([value, name]) => el('option', { value, text:name })))
      select.value = at
    }
    select.addEventListener('focus', fill)
    select.addEventListener('change', () => {
      const kind = select.value[0], value = select.value.slice(1), base = this.base
      const own = kind === 'c' ? m => Model.scope(this.page, m, this.context).met(value) : kind === 'v' ? m => Values.text(field, m, this.context) === value : null
      this.grid.accept = own && base ? m => base(m) && own(m) : own || base
      this.grid.draw()
    })
    setTimeout(fill, 600)
    fill()
    return select
  }
  /** Columns and states a filter can ask for. */
  fields() {
    const grid = this.grid, page = this.page, kind = n => n.type === 'bool' ? 'bool' : /^(ipaddr|ip6addr|network|network6)$/.test(n.type) ? 'address'
      : !n.values && /^(number|integer|bignumber|unit|bigunit|bytes|bigbytes|kbytes|bitrate|bigbitrate|interval|fixedpoint|decimal|age|changerate|bigchangerate|bigbitchangerate)$/.test(n.type) ? 'number' : 'text'
    const node = x => x.node.type === 'opt' || x.node.type === 'not' ? Values.first(x.node) : x.node
    const list = grid.all.map(x => ({ title:x.title, column:x, kind:kind(node(x)), on:m => !!Values.get(x.node, m, this.context) }))
    if (grid.notes) list.push({ title:'Comment', column:Grid.comment, kind:'text' })
    const state = (title, on) => list.push({ title, kind:'bool', on })
    if (this.canEnable) state('Enabled', m => !m[MARKS.enable])
    for (const n of page.c || []) {
      if (n.type === 'dynamic') state('Dynamic', m => !!m[MARKS.dynamic])
      if (n.type === 'invalid') state('Invalid', m => !!m[MARKS.invalid])
      if (n.type === 'flag' && n.name) state(n.name, m => !!Values.get(n, m, this.context))
    }
    return list.sort((a, b) => a.title.localeCompare(b.title, undefined, { sensitivity:'base' }))
  }
  /** Show the lines of the filter, and use them while it is switched on. */
  narrow(start) {
    if (start) { this.sieve.hidden = false; this.knob.setAttribute('aria-checked', 'true') }
    if (!this.conditions) {
      this.choices = this.fields()
      this.conditions = []
      if (this.choices.length) this.line()
    }
    if (start) {
      const at = this.choices.findIndex(x => x.kind === 'text')
      this.conditions[0].field.selectedIndex = Math.max(0, at)
      this.conditions[0].show()
      this.conditions[0].value.value = start[0][0]
      this.conditions[0].how.value = 'contains'
    }
    this.apply(this.sieve.hidden)
    if (!this.sieve.hidden) this.conditions[0].value.focus()
  }
  apply(off = false) {
    try {
      this.grid.filters = off ? [] : this.conditions.map(x => x.test()).filter(Boolean)
      this.grid.draw()
    } catch (error) { Notice.error(error) }
  }
  line(after = -1) {
    const x = new Condition(this.grid, this.choices)
    this.conditions.splice(after + 1, 0, x)
    this.lines()
    x.value.focus()
  }
  lines() {
    this.sieve.replaceChildren(...this.conditions.map((x, i) => el('div', { class:'ask', keydown:e => { if (e.key === 'Enter' && e.target.matches('input')) this.apply() } }, x.field, x.how, x.box,
      press('+', () => this.line(i), 'step', { 'aria-label':'Add a condition' }),
      press('−', () => { if (this.conditions.length > 1) this.conditions.splice(i, 1); else x.show(); this.lines(); this.apply() }, 'step', { 'aria-label':'Remove this condition' }),
      i ? null : press('Clear', () => { this.conditions = []; this.line(); this.apply() }, 'soft'), i ? null : press('Apply', () => this.apply(), 'primary'))))
  }
  async change(rows, cmd, data) {
    try { for (const m of rows) await Api.call(this.page.path, cmd, { [ID]:m[ID], ...data }) } finally {
      Names.stale()
      await this.now()
      App.state()
    }
  }
  enable(on) { return this.change(this.chosen().filter(m => !!m[MARKS.enable] === on), CMD.SET, { [MARKS.enable]:!on }) }
  async remove() {
    const rows = this.chosen(), path = this.page.console || ''
    // Undo brings back what is only a setting. For the rest the page asks first.
    if (/^(file|disk|certificate|container|app|partition)(\/|$)|^(system\/package|user-manager\/database)/.test(path) || Model.has(this.page, 'file')) {
      const name = rows.length === 1 ? Model.nameOf(this.grid.pageOf(rows[0]), rows[0], this.context) : ''
      if (!await confirmed(rows.length === 1 ? 'Remove ' + (name || 'this item') + '?' : 'Remove ' + rows.length + ' items?', 'Remove', 'danger')) return
    }
    await this.change(rows, CMD.REMOVE, {})
    Notice.show('Removed')
  }
  moving(on) {
    this.grid.moving = on ? new Set(this.chosen().map(m => m[ID])) : null
    if (on && this.grid.sort) { this.grid.sort = null; this.grid.heads() }
    this.grid.draw()
  }
  async move(ids, before) {
    try {
      for (const m of this.grid.rows.filter(m => ids.includes(m[ID]))) await Api.call(this.page.path, CMD.MOVE, { [ID]:m[ID], ufe0005:before })
      Notice.show('Moved')
    } catch (error) { Notice.error(error) }
    await this.now()
    App.state()
  }
  /** Views OpenROS had before these windows: graph history and the network map. */
  special() {
    const [group, table] = this.page.path, graph = group === 25 && { 1:'queue', 4:'interface', 6:'resource' }[table]
    const path = graph ? `tool/graphing/${graph}-graphs` : this.page.console || '', map = /^dude\/network-maps\/network-map/.test(path)
    if (!graph && !map) return
    current.path = path
    const place = el('div')
    this.split.before(place)
    request('/rest/' + path).catch(() => []).then(rows => {
      const view = this.stopped ? null : graph ? historyChart(rows) : dudeMap(rows)
      if (view) place.append(view)
    })
  }
  stop() { super.stop(); current.path = '' }
}

/** A page with a form: states above it, the form, and its buttons and errors in a bar below. */
class Sheet extends View {
  constructor(page) {
    super(page)
    this.el.classList.add('sheet')
    this.pills = el('div', { class:'pills', hidden:true })
    this.body = el('div', { class:'body' })
    this.fault = el('p', { class:'fault', role:'alert', hidden:true })
    this.buttons = el('div', { class:'buttons' })
    this.foot = el('div', { class:'foot', hidden:true }, this.buttons, this.fault)
    this.side = new Side()
    this.column = el('div', { class:'column' }, el('div', { class:'inner' }, this.pills, this.body), this.foot)
    this.el.append(this.column, this.side.el)
    this.el.addEventListener('keydown', e => {
      // Enter in a text field is the main button, as in a window of its own.
      if (e.key === 'Enter' && e.target.matches('.body input[type=text], .body input[type=password]') && this.main && !this.main.disabled) { e.preventDefault(); this.main.click() }
    })
  }
  act(text, work, kind = '') { return press(text, () => this.attempt(work), kind) }
  async attempt(work) {
    this.fail(null)
    try { return await work() } catch (error) { this.fail(error) }
  }
  fail(error) {
    this.fault.hidden = !error
    this.fault.textContent = error ? error.message || String(error) : ''
    if (error) Notice.show(this.fault.textContent, true, this.trying || 'Failed')
  }
  bottom(left, right) {
    this.buttons.replaceChildren(...left.filter(Boolean), el('span', { class:'gap' }), ...right.filter(Boolean))
    this.foot.hidden = !left.concat(right).some(Boolean)
    this.main = right.filter(Boolean).pop()
  }
  states(page, m, fresh) {
    const list = Model.states(page, m, this.context, fresh), text = JSON.stringify(list)
    if (text === this.stated) return
    this.stated = text
    this.pills.replaceChildren(...list.map(([name, on]) => el('span', { class:on ? 'pill on' : 'pill', text:on ? name : 'not ' + name })))
    this.pills.hidden = !list.length
  }
}

class RowView extends Sheet {
  constructor(page, ident) {
    super(page)
    this.trying = 'Failed to save'
    this.isNew = ident === 'new'
    this.id = this.isNew ? null : ident[0] === '*' ? parseInt(ident.slice(1), 16) : Number(ident)
    if (this.isNew) {
      this.own = page
      this.begin(page, App.take())
    } else this.poll(() => this.load(), Math.max(1000, page.autorefresh || 5000))
  }
  async load() {
    const rows = await Api.list(this.page.path)
    const m = rows.find(x => x[ID] === this.id)
    if (!m) {
      const gone = new Error('This item does not exist any more')
      if (!this.form) throw gone
      this.trouble(gone)
      return
    }
    if (this.form) this.form.rebase(m)
    else {
      this.own = Model.pageFor(this.page, m)
      this.build(m)
    }
    this.name(m)
    this.states(this.own, m)
    this.side.check()
  }
  async begin(page, preset) {
    const { rows, fresh } = await Api.fresh(page.path).catch(() => ({ rows:[] }))
    if (this.stopped) return
    this.fresh = fresh
    const m = { ...Model.typing(page), ...preset.values }, named = typeof page.nameval === 'string' && Model.slot(page, page.nameval)
    if (page.prefix && named && named.type === 'string' && !named.ro && m[named.id] === undefined) {
      // The first free name, such as bridge1.
      const used = new Set(rows.map(x => x[named.id]))
      let i = 1
      while (used.has(page.prefix + i)) i++
      m[named.id] = page.prefix + i
    }
    this.build(m)
    // Some buttons make the item at once. If the router refuses it, the form stays open.
    if (preset.start) this.attempt(() => this.save(false))
  }
  name(m) {
    const text = Model.nameOf(this.own, m, this.context) || ''
    if (text !== this.title) App.heading(this.own.name || Model.title(this.own), this.title = text)
  }
  async save(stay) {
    const { form, own:page } = this, data = form.collect()
    if (this.isNew) {
      const reply = await Api.call(page.path, CMD.ADD, { ...Model.typing(page), ...data })
      Names.stale()
      App.state()
      this.saved = true
      if (stay && reply[ID] !== undefined) return App.go(page, String(reply[ID]))
    } else if (Object.keys(data).length) {
      await Api.call(page.path, CMD.SET, { [ID]:this.id, ...data })
      Names.stale()
      App.state()
      form.saved = { ...form.m }
      if (stay) return this.now()
    }
    if (!stay) App.up()
  }
  build(m) {
    // What the router made by itself can be read here, and not changed.
    const page = this.own, fixed = !!page.ro || !this.isNew && !!m[MARKS.dynamic] && Model.has(page, 'dynamic')
    const form = this.form = new Form(page, page.c || [], { message:m, isNew:this.isNew, fresh:this.fresh, fixed, folds:true, commands:null, changed:() => this.fail(null) })
    const commands = this.commands = new Commands(page, { form, done:() => this.now && this.now() })
    this.bottom([fixed ? null : press('Cancel', () => App.up(true), 'danger')],
      fixed ? [] : [this.act('Apply', () => this.save(true), 'second'), this.act('OK', () => this.save(false), 'primary')])
    const list = []
    if (!this.isNew) {
      const known = Model.creatable(this.page)
      if (page.removable || !page.ro && known.length) list.push(['Remove', () => this.attempt(async () => {
        const path = this.page.console || ''
        if (/^(file|disk|certificate|container|app)(\/|$)/.test(path) && !await confirmed('Remove ' + (Model.nameOf(page, form.m, this.context) || 'this item') + '?', 'Remove', 'danger')) return
        await Api.call(page.path, CMD.REMOVE, { [ID]:this.id })
        Names.stale()
        App.state()
        this.saved = true
        Notice.show('Removed')
        App.up()
      })])
      if (!page.ro && !page.nonaddable && known.includes(page)) list.push(['Copy', () => {
        const values = { ...form.m }
        const named = typeof page.nameval === 'string' && Model.slot(page, page.nameval)
        for (const id of [ID, MARKS.dynamic, MARKS.invalid, 'sfe0010', page.prefix && named ? named.id : '']) delete values[id]
        App.go(page, 'new', { values })
      }])
    }
    for (const n of commands.list('row')) list.push([n.name, () => commands.run(n), () => commands.allowed(n, form.saved || m) ? !this.isNew || !!n.global : null])
    if (fixed) list.push(['Close', () => App.up()])
    this.side.fill(list, [])
    this.body.replaceChildren(form.el)
    if (this.isNew) {
      App.heading((page.nameval ? 'New ' : '') + (page.name || Model.title(page)))
      this.states(page, {}, true)
    } else form.graphs.forEach(g => g.push(m))
  }
  redraw() { if (this.form) { this.form.update(); this.side.check() } }
  dirty() { return !!this.form && !this.saved && !this.own.ro && (this.isNew ? this.form.touched : this.form.changedFields().length > 0) }
}

class SettingsView extends Sheet {
  constructor(page) {
    super(page)
    this.trying = 'Failed to save'
    this.poll(() => this.load(), Math.max(1000, page.autorefresh || 5000))
  }
  async load() {
    const m = await Api.call(this.page.path, this.page.getcmd || CMD.ITEM_GET)
    delete m[ID]
    if (this.form) this.form.rebase(m)
    else this.build(m)
    this.states(this.page, m)
    const extra = this.form.extra
    if (extra) Object.assign(this.form.m, await Api.call(extra.path, extra.cmd || CMD.ITEM_GET).catch(() => ({})))
    if (extra) this.form.update()
    for (const work of this.form.refreshers || []) work()
    this.side.check()
  }
  build(m) {
    const page = this.page, quick = !!(page.window && page.window.selector)
    this.commands = new Commands(page, { row:() => this.form.m, done:() => this.now() })
    const form = this.form = new Form(page, page.c || [], { message:m, fixed:!!page.ro, commands:this.commands, changed:() => this.fail(null) })
    const editable = !page.ro && form.entries.some(x => x.field && !x.n.ro)
    const save = async () => {
      const data = form.collect()
      if (Object.keys(data).length) await Api.call(page.path, page.setcmd || CMD.ITEM_SET, data)
      Names.stale()
      form.saved = { ...form.m }
      await this.now()
      App.state()
    }
    const apply = () => save().then(() => Notice.show('Saved'))
    // Settings beside another page close to it. Those a window opens with stay.
    const second = App.second(page) || !!page.hide
    if (!editable) this.bottom([], [])
    else if (second) this.bottom([press('Cancel', () => App.up(true), 'danger')], [this.act('Apply', apply, 'second'), this.act('OK', () => save().then(() => App.up()), 'primary')])
    else this.bottom([], [this.act(quick ? 'Apply Configuration' : 'Apply', apply, 'primary')])
    const list = this.commands.list('settings').map(n => [n.name, () => this.commands.run(n), () => this.commands.allowed(n, this.form.m) || null])
    if (second && !editable) list.push(['Close', () => App.up()])
    this.side.fill([...list, ...App.jobs(page)], App.beside(page))
    this.body.replaceChildren(form.el)
    form.graphs.forEach(g => g.push(m))
  }
  redraw() { if (this.form) this.form.update() }
  dirty() { return !!this.form && !this.page.ro && this.form.changedFields().length > 0 }
}

/** A command that runs until it is stopped: a growing table, or one answer that changes. */
class RunView extends Sheet {
  constructor(page) {
    super(page)
    const preset = App.take()
    const query = page.type === 'query'
    this.form = new Form({ ...page, c:[...(page.request || []), ...(page.c || [])] }, page.request || [], { isNew:true, marks:false, folds:true, message:preset.values || {}, changed:() => this.fail(null) })
    this.start = this.act('Start', () => this.task === undefined && !this.busied ? this.run() : this.end(), 'primary')
    this.state = el('span', { class:'count', role:'status' })
    this.commands = new Commands(page, { row:() => this.grid && this.grid.rows.find(m => this.grid.picked.has(m[ID])) || null })
    const links = (page.request || []).concat(page.c || []).filter(n => n.type === 'contextmenu' && n.open)
    this.bottom([press('Back', () => App.up(), 'danger'), this.state], [this.start])
    const output = el('div', { class:'output' })
    if (query) {
      this.grid = new Grid(page, { context:this.context })
      this.grid.after = () => {}
      output.append(this.grid.el, this.grid.more)
    }
    if (page.status && page.status.length || !query) {
      this.answer = new Form(page, page.status && query ? page.status : page.c || [], { fixed:true, marks:false })
      this.answer.el.classList.add('answer')
      output.append(this.answer.el)
    }
    this.output = el('details', { class:'group', open:!query || !!preset.start || !!page.autostart || !this.form.entries.some(x => x.field) }, el('summary', { text:'Output' }), output)
    this.body.append(this.form.el, this.output)
    this.side.fill(links.map(n => [n.name, () => this.commands.run(n)]), [])
    if (preset.start || page.autostart) queueMicrotask(() => this.start.click())
  }
  get oneShot() { return this.page.startcmd === undefined || this.page.startcmd === NONE }
  async run() {
    const data = this.form.collect(), page = this.page
    if (page.confirm && !await confirmed(page.confirm, 'Start', 'primary')) return
    this.rows = new Map()
    this.cursor = undefined
    this.output.open = true
    if (this.grid) this.grid.set([])
    this.busy(true, 'Starting…')
    try {
      if (this.oneShot) {
        const reply = await Api.alone(page.path, page.getallcmd || CMD.LIST, data)
        this.take(reply)
        this.busy(false, 'Finished')
        return
      }
      const reply = await Api.call(page.path, page.startcmd, data)
      this.task = reply[ID]
      if (this.stopped) return this.end()
      this.busy(true, 'Running')
      this.again()
    } catch (error) {
      this.busy(false, '')
      throw error
    }
  }
  busy(on, text) {
    this.busied = on
    this.start.textContent = on ? 'Stop' : 'Start'
    this.start.disabled = on && this.task === undefined
    this.state.textContent = text
  }
  async again() {
    const page = this.page, task = this.task
    if (task === undefined) return
    try {
      const ask = { [ID]:task }
      if (this.cursor !== undefined) ask.ufe0003 = this.cursor
      const reply = await Api.call(page.path, this.grid ? page.getallcmd || CMD.LIST : page.pollcmd || CMD.POLL, ask)
      if (this.task !== task) return
      this.take(reply)
      if (reply.bfe000b) {
        // It ended by itself and the router has already forgotten it.
        this.task = undefined
        this.busy(false, 'Finished')
        if (page.autoclose) { Notice.show(Model.title(page) + ': done'); App.up() }
        return
      }
    } catch (error) {
      if (this.task !== task) return
      this.task = undefined
      this.busy(false, 'Failed')
      this.fail(error)
      return
    }
    this.timer = setTimeout(() => this.again(), Math.max(300, page.autorefresh || 1000))
  }
  take(reply) {
    const page = this.page
    if (!this.grid) {
      this.answer.rebase(reply)
      return
    }
    const rows = reply.Mfe0002 || []
    if (!page.autoscroll) this.rows = new Map()
    for (const m of rows) this.rows.set(m[ID] ?? this.rows.size, m)
    if (reply.ufe0003 !== undefined) this.cursor = reply.ufe0003
    while (this.rows.size > (page.autolimit || 2000)) this.rows.delete(this.rows.keys().next().value)
    const box = this.grid.el, bottom = box.scrollHeight - box.scrollTop - box.clientHeight < 30
    this.grid.limit = 2000
    this.grid.set([...this.rows.values()])
    if (page.autoscroll && bottom) box.scrollTop = box.scrollHeight
    if (this.answer && rows.length) this.answer.rebase(rows[rows.length - 1])
  }
  async end() {
    clearTimeout(this.timer)
    const task = this.task
    this.task = undefined
    if (task === undefined) return
    this.busy(false, 'Stopped')
    await Api.send('POST', 'objects', { calls:[{ path:this.page.path, cmd:this.page.cancelcmd || CMD.CANCEL, data:{ [ID]:task } }] }, { keepalive:true }).catch(() => {})
  }
  redraw() { this.form.update(); if (this.grid) this.grid.draw() }
  stop() { this.end(); super.stop() }
}

/** One command with its values, such as a new password. */
class DoView extends Sheet {
  constructor(page) {
    super(page)
    const preset = App.take(), name = Model.title(page)
    this.trying = 'Failed'
    this.form = new Form(page, page.c || [], { isNew:true, marks:false, message:preset.values || {}, changed:() => this.fail(null) })
    const run = this.act(name, async () => {
      const data = { ...preset.hidden, ...this.form.collect() }
      if (page.confirm && !await confirmed(page.confirm, name, 'danger')) return
      await Api.alone(page.path, page.cmd, data)
      Notice.show(name + ': done')
      this.sent = true
      if (page.hide) App.up()
    }, 'primary')
    this.bottom([press('Cancel', () => App.up(), 'danger')], [run])
    this.body.append(this.form.el)
    this.side.fill([], App.beside(page))
    if (preset.start) queueMicrotask(() => run.click())
  }
  /** A command without values is one question, not a page. */
  static async ask(page) {
    const name = Model.title(page), preset = App.take()
    try {
      if (!await confirmed(page.confirm || name + '?', name, page.confirm ? 'danger' : 'primary')) return
      await Api.alone(page.path, page.cmd, { ...preset.hidden, ...preset.values })
      Notice.show(name + ': done')
    } catch (error) { Notice.error(error) }
  }
  redraw() { this.form.update() }
}

/** A few questions in a row. The router chooses the next one and proposes its answer. */
class SetupView extends Sheet {
  constructor(page) {
    super(page)
    this.steps = Model.sections(page.c || []).filter(s => s.tab)
    this.past = []
    this.state = {}
    this.show(1)
  }
  show(at, note = '') {
    const step = this.steps[at - 1]
    if (!step) return
    this.at = at
    const form = this.form = new Form(this.page, step.c, { message:this.state, isNew:true, marks:false, changed:() => this.fail(null) })
    this.body.replaceChildren(...[el('h2', { class:'step', text:step.tab.title || step.tab.name }), note && el('p', { class:'hint', text:note }), form.el].filter(Boolean))
    const back = press('Back', () => { const [old, state] = this.past.pop(); this.state = state; this.show(old) }, 'second')
    back.disabled = !this.past.length
    this.bottom([press('Cancel', () => App.up(), 'danger')], [back, this.act('Next', () => this.next(), 'primary')])
  }
  async next() {
    const values = this.form.collect(), before = this.state, state = { ...before, ...values }
    for (const n of this.steps[this.at - 1].c) if (Model.isField(n)) for (const id of Fields.spots(n)) if (!(id in values)) delete state[id]
    const reply = await Api.call(this.page.path, 0xfe0008, { ufe000e:this.at, mfe000f:state })
    if (reply.bfe000b) {
      Notice.show(Model.title(this.page) + ': done')
      Names.stale()
      return App.up()
    }
    this.past.push([this.at, before])
    this.state = reply.mfe000f || state
    this.show(reply.ufe000e || this.at + 1, reply.sfe0009)
  }
  redraw() { this.form.update() }
}

/** Files travel in blocks through the calls WinBox uses for them. */
const Files = {
  call:(cmd, data) => Api.send('POST', 'files', { cmd, data }),
  async upload() {
    const input = el('input', { type:'file' })
    const file = await new Promise(done => { input.addEventListener('change', () => done(input.files[0])); input.addEventListener('cancel', () => done(null)); input.click() })
    if (!file) return
    const bytes = new Uint8Array(await file.arrayBuffer())
    const handle = (await this.call(1, { s1:file.name })).ufe0001, SIZE = 32768
    for (let at = 0; at === 0 || at < bytes.length; at += SIZE) {
      const block = bytes.subarray(at, at + SIZE)
      await this.call(2, { [ID]:handle, r3:Array.from(block, x => x.toString(16).padStart(2, '0')).join(''), b4:at + SIZE >= bytes.length })
    }
    Notice.show(file.name + ' uploaded')
  },
  async download(name) {
    const handle = (await this.call(3, { s1:name })).ufe0001, blocks = []
    for (let last = false; !last;) {
      const reply = await this.call(4, { [ID]:handle, u2:32768 })
      blocks.push(Uint8Array.from((reply.r3 || '').match(/../g) || [], x => parseInt(x, 16)))
      last = reply.b4
    }
    const url = URL.createObjectURL(new Blob(blocks))
    el('a', { href:url, download:name.split('/').pop() }).click()
    setTimeout(() => URL.revokeObjectURL(url), 10000)
  }
}
