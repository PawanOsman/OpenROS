// Copyright (c) 2026 OpenROS contributors
// SPDX-License-Identifier: MIT
// https://github.com/PawanOsman/OpenROS
// A form over one message: a table row, a settings tab, or what a command asks for.
'use strict'

class Form {
  /** nodes: the description. message: the values. A new message starts with the defaults of the fields it shows. */
  constructor(page, nodes, { message = {}, isNew = false, fresh = {}, fixed = false, changed = () => {}, commands = null, marks = true, folds = false } = {}) {
    Object.assign(this, { page, nodes, isNew, fresh, fixed, changed, commands, folds })
    this.m = { ...message }
    this.saved = isNew ? {} : { ...message }
    this.entries = []
    this.seeded = new Set()
    this.context = Context.on(page, { isNew, holds:p => this.scope.holds(p) })
    this.scope = Model.scope(page, this.m, this.context)
    this.el = el('div', { class:'form' })
    this.graphs = []
    if (marks) this.marks()
    for (const section of Model.sections(nodes)) this.section(section)
    this.update(true)
  }

  /** The switch and the comment that most rows have. They are first in every form. */
  marks() {
    const box = el('div', { class:'rows' })
    if (this.nodes.some(n => n.type === 'enable')) {
      const field = { name:'Enabled', type:'bool', id:MARKS.enable, inv:1 }
      if (this.isNew) this.m[MARKS.enable] = !!this.fresh[MARKS.enable]
      this.add(field, box)
    }
    if (this.nodes.some(n => n.type === 'comment')) this.add({ name:'Comment', type:'multilinestring', id:MARKS.comment, lines:1 }, box)
    if (box.children.length) this.el.append(this.first = el('section', { class:'group' }, box))
  }

  section({ tab, c }) {
    const box = el('div', { class:'rows' })
    c.forEach(n => this.add(n, box))
    if (!box.children.length) return
    const name = tab && (tab.title || tab.name), first = this.first
    this.first = null
    // Fields without a heading go on below the switch and the comment.
    if (!name && !tab && first) {
      first.append(box)
      return
    }
    const part = name ? el('details', { class:'group' }, el('summary', { text:name }), box) : el('section', { class:'group' }, box)
    if (name) {
      // The first group of an item is open. The others keep the state they were left in.
      const key = 'open ' + Model.title(this.page) + '/' + name, usual = !this.folds || !this.named || tab.priority > 0
      this.named = true
      part.open = this.folds ? store.get(key, usual) : true
      if (this.folds) part.firstChild.addEventListener('click', () => store.set(key, !part.open))
    }
    this.el.append(part)
    this.entries.push({ n:tab || {}, el:part, box, group:true })
  }

  add(n, parent) {
    const entry = { n, group:false }
    const inside = (cls, list) => {
      const box = el('div', { class:cls })
      list.forEach(x => this.add(x, box))
      return box
    }
    switch (n.type) {
      case 'separator': entry.el = el('hr'); entry.line = true; break
      case 'label': entry.el = el('p', { class:'hint', text:n.name }); break
      case 'deck':
        entry.panes = n.panes.map(pane => ({ pane, el:inside('rows', pane.c || []) }))
        entry.el = el('div', { class:'rows' }, entry.panes.map(x => x.el))
        break
      case 'statusbar': return // Said above the form.
      case 'object': case 'autoset': case 'preset': case 'status':
        if (!n.c || !n.c.length) return
        entry.el = inside('rows' + (n.type === 'status' ? ' status' : ''), n.c)
        if (n.type === 'status' && n.path) this.extra = n
        break
      case 'toolbar':
        if (!this.commands) return
        entry.el = this.toolbar(n)
        break
      case 'toggle':
        entry.el = el('div', { class:'field' }, el('span', { class:'label', text:'' }), el('label', { class:'value' }, el('input', { type:'checkbox', change:e => {
          Context.modes[n.name] = e.target.checked
          this.update()
        } }), n.modes[1]))
        break
      case 'graphbox': case 'graph':
        entry.el = el('div', { class:'graphs' }, (n.graphs || [n]).map(g => {
          const graph = new Graph(g, this)
          this.graphs.push(graph)
          return graph.el
        }))
        break
      case 'table': entry.el = this.table(n); break
      default:
        if (!Model.isField(n) || Model.unseen(n)) return
        // Types that only say something about the row, such as its kind, have no editor.
        if (n.type === 'lookup' || n.type === 'objtype') entry.show = true
        entry.field = true
        entry.el = el('div', { class:'field' })
    }
    this.entries.push(entry)
    parent.append(entry.el)
  }

  toolbar(n) {
    return el('div', { class:'toolbar' }, n.c.filter(x => x.type === 'doit' || x.type === 'contextmenu' && x.open).map(x => {
      const b = press(x.name, () => this.commands.run(x), 'soft')
      this.entries.push({ n:x, el:b, group:true })
      return b
    }))
  }

  /** A small table inside a form, such as the networks a wireless client sees. */
  table(n) {
    const box = el('div', { class:'scroll' }), fields = n.views.filter(x => Model.isField(x) && x.name && !x.nonpublic)
    const names = fields.length ? fields : n.views.filter(Model.isField)
    let busy = false
    this.refreshers = [...(this.refreshers || []), async () => {
      if (busy || !box.isConnected) return
      busy = true
      try {
        const rows = await Api.list(n.path)
        box.replaceChildren(el('table', {}, el('thead', {}, el('tr', {}, names.map(x => el('th', { text:x.title || x.name })))),
          el('tbody', {}, rows.map(m => el('tr', {}, names.map(x => el('td', { text:Values.text(x, m, this.context) })))))))
      } catch { box.replaceChildren() } finally { busy = false }
    }]
    return box
  }

  /** Apply the conditions, fill new fields with their defaults, and show the values. */
  update(fresh = false) {
    for (let round = 0; round < 6; round++) {
      this.scope = Model.scope(this.page, this.m, this.context)
      if (!this.isNew || !this.seed()) break
    }
    const hidden = new Set()
    for (const entry of this.entries) {
      const mode = entry.n.type || entry.n.on !== undefined ? this.scope.state(entry.n) : 'show'
      const away = mode === 'hide' || entry.group && mode === 'gray'
      entry.el.hidden = away
      if (away) hidden.add(entry.el)
      if (entry.panes) {
        const shown = new Set(this.scope.pane(entry.n))
        entry.panes.forEach(x => { x.el.hidden = !shown.has(x.pane) })
      }
      if (entry.field && !away) this.editor(entry, mode, fresh)
    }
    // A heading or a line without anything below it says nothing.
    for (const entry of this.entries) if (entry.box && !entry.el.hidden) entry.el.hidden = !this.visible(entry.box)
    for (const line of this.el.querySelectorAll('hr')) {
      let next = line.nextElementSibling, prev = line.previousElementSibling
      while (next && (next.hidden || !this.visible(next) && next.tagName !== 'HR')) next = next.nextElementSibling
      while (prev && (prev.hidden || !this.visible(prev) && prev.tagName !== 'HR')) prev = prev.previousElementSibling
      line.classList.toggle('idle', !next || next.tagName === 'HR' || !prev)
    }
  }
  visible(box) {
    if (box.hidden) return false
    if (!box.classList.contains('rows')) return box.tagName !== 'HR'
    return [...box.children].some(x => this.visible(x))
  }
  editor(entry, mode, fresh) {
    const n = entry.n, kind = this.fixed || entry.show || n.ro || mode === 'read' ? 'fixed' : 'edit'
    if (entry.kind !== kind) {
      entry.kind = kind
      entry.body = Fields.edit(n, this.m, this.context, () => { this.touched = true; this.update(); this.changed() },
        { fixed:kind === 'fixed', toolbar:x => this.commands ? this.toolbar(x) : el('span') })
      const row = Fields.labelled(n, entry.body)
      entry.el.replaceChildren(...row.childNodes)
    }
    entry.el.classList.toggle('gray', mode === 'gray')
    entry.el.inert = mode === 'gray'
    entry.body.sync(fresh)
    const value = Values.get(n, this.m, this.context), wrong = kind === 'edit' && (entry.body.error && !!entry.body.error() || n.req && (value === undefined || value === '') && mode !== 'gray')
    entry.el.classList.toggle('bad', !!wrong)
    entry.el.classList.toggle('set', kind === 'edit' && !wrong && Fields.chosen(n) && value !== undefined)
    const empty = value === undefined || Array.isArray(value) && !value.length
    if (kind === 'fixed' && (n.hideonempty || n.hidebydefault) && value === undefined || n.max === 0 && n.hideonempty && empty) entry.el.hidden = true
  }
  /** Every field that is on screen, with the entries of the panes that are open. */
  open() {
    return this.entries.filter(x => x.field && !x.el.hidden && !x.el.closest('.form [hidden]'))
  }
  /** What the router starts a field with, when the field can hold it. */
  given(n, list) {
    const m = {}
    for (const id of Fields.spots(n)) if (this.fresh[id] !== undefined) m[id] = this.fresh[id]
    if (!Object.keys(m).length) return undefined
    const v = Values.get(n, m, this.context)
    if (v === undefined || list && !list.some(([id]) => id === v)) return undefined
    // A form that holds a word or something else shows what it knows a word for.
    if (n.type === 'union') {
      const one = n.c[v.i]
      if (one.type === 'enm' && !Values.choices(one.values, this.context, m).some(([id]) => id === v.v)) return undefined
    }
    try { Values.check(n, v, this.context, m) } catch { return undefined }
    return v
  }
  seed() {
    let added = false
    const shown = (n, parentOpen) => {
      if (!parentOpen) return
      const mode = n.type ? this.scope.state(n) : 'show'
      if (n.hide && n.type !== 'opt' || mode === 'hide' && !n.nonpublic) return
      if (n.type === 'deck') return this.scope.pane(n).forEach(p => (p.c || []).forEach(x => shown(x, true)))
      if (Model.boxes.has(n.type) && !Model.isField(n)) return (n.c || []).forEach(x => shown(x, true))
      if (!Model.isField(n) || n.ro || n.nonpublic || this.seeded.has(n)) return
      this.seeded.add(n)
      if (Values.get(n, this.m, this.context) !== undefined) return
      const list = n.type === 'enm' ? Values.choices(n.values, this.context, this.m) : null, has = id => list.some(x => x[0] === id)
      // Its choices may still be on the way. A text needs none.
      if (n.type !== 'string' && Values.sources(n).filter(path => { Names.get(path); return !Names.known(path) }).length) { this.seeded.delete(n); return }
      let v = this.given(n, list)
      if (v === undefined) v = Values.initial(n, this.context)
      if (list && (v === undefined || v === NONE && !has(v))) {
        const time = (n.c || []).find(x => x.nowdef)
        // A list always has a choice. What the router leaves out is zero, and without such a choice the first one is on top.
        if (n.values.type === 'defenum') v = n.values.defid
        else if (time) v = Values.initial(time, this.context)
        else if (!n.opt) v = has(0) && this.fresh[n.id] === undefined ? 0 : [...list].sort((a, b) => String(a[1]).localeCompare(String(b[1]), undefined, { numeric:true, sensitivity:'base' }))[0]?.[0]
      }
      if (v === undefined) return
      Values.put(n, v, this.m, this.context)
      added = true
    }
    this.nodes.forEach(n => shown(n, true))
    return added
  }

  /** Take newer values from the router, but keep what the user changed. */
  rebase(message) {
    const next = { ...message }
    for (const entry of this.entries) if (entry.field && entry.kind === 'edit' && this.dirty(entry.n)) {
      Fields.wipe(entry.n, next)
      for (const id of Fields.spots(entry.n)) if (this.m[id] !== undefined) next[id] = this.m[id]
    }
    this.saved = { ...message }
    // Editors hold on to this object.
    for (const id of Object.keys(this.m)) if (!(id in next)) delete this.m[id]
    Object.assign(this.m, next)
    this.update()
    this.graphs.forEach(g => g.push(this.m))
  }
  reset() {
    for (const id of Object.keys(this.m)) delete this.m[id]
    Object.assign(this.m, this.saved)
    this.update(true)
  }
  dirty(n) { return JSON.stringify(Fields.part(n, this.m, this.context)) !== JSON.stringify(Fields.part(n, this.saved, this.context)) }
  changedFields() { return this.entries.filter(x => x.field && x.kind === 'edit' && !x.el.closest('[hidden]') && this.dirty(x.n)) }

  /** The request for what is on screen: every value of a new item, otherwise what changed and what was cleared. */
  collect() {
    const out = {}, cleared = []
    for (const entry of this.open()) {
      const n = entry.n, name = n.title || n.name || 'A field'
      if (entry.kind !== 'edit' || entry.el.inert) continue
      const fail = text => {
        const at = entry.body.focus
        for (let up = entry.el; up && up !== this.el; up = up.parentNode) if (up.tagName === 'DETAILS') up.open = true
        entry.el.classList.add('bad')
        if (at) at.focus()
        throw new Error(name + ': ' + text)
      }
      const bad = entry.body.error && entry.body.error()
      if (bad) fail(bad)
      const v = Values.get(n, this.m, this.context)
      if (n.req && v === undefined) fail('Enter a value')
      if (this.isNew || this.dirty(n)) try { Values.check(n, v, this.context, this.m) } catch (error) { fail(error.message) }
      const now = Fields.part(n, this.m, this.context)
      if (this.isNew) {
        for (const [id, value] of Object.entries(now)) if (!(n.id === MARKS.comment && !value)) out[id] = value
        continue
      }
      const before = Fields.part(n, this.saved, this.context)
      if (JSON.stringify(now) === JSON.stringify(before)) continue
      Object.assign(out, now)
      if (v === undefined && Object.keys(now).length) continue // An "is set" bit already says that the value is gone.
      for (const id of Object.keys(before)) if (!(id in now)) cleared.push(WIRE[id[0]] * 0x1000000 + parseInt(id.slice(1), 16))
    }
    const lost = cleared.filter(code => !Object.keys(out).some(id => WIRE[id[0]] * 0x1000000 + parseInt(id.slice(1), 16) === code))
    if (lost.length) out[CLEARED] = lost
    return out
  }
}

/** Lines of the values a row had while its form was open, with their current, average and highest value. */
class Graph {
  constructor(n, form) {
    Object.assign(this, { n, form, points:[], size:220 })
    this.curves = (n.curves || []).slice(0, 4)
    this.picture = el('svg', { viewBox:'0 0 600 150', preserveAspectRatio:'none', role:'img', 'aria-label':n.name || 'Graph' })
    this.scale = el('div', { class:'scale' })
    this.axis = el('div', { class:'axis' })
    this.table = el('table')
    this.el = el('figure', { class:'graph' }, n.name ? el('figcaption', { text:n.name }) : null, el('div', { class:'plot' }, this.scale, this.picture), this.axis, this.table)
    this.el.hidden = !this.curves.length
  }
  node(curve) { return Model.slot(this.form.page, curve.value) }
  text(curve, value) {
    const n = this.node(curve)
    if (!n || value === undefined) return ''
    try { return Values.show(n, Math.round(value), this.form.context, {}) } catch { return Values.grouped(Math.round(value)) }
  }
  push(m) {
    if (!this.curves.length) return
    this.points.push([Date.now(), this.curves.map(curve => {
      const n = this.node(curve), v = n && Values.get(n, m, this.form.context)
      return typeof v === 'number' || typeof v === 'string' ? Number(Values.signed(n, v)) : undefined
    })])
    if (this.points.length > this.size) this.points.shift()
    const now = this.points[this.points.length - 1][0], span = Math.max(60000, now - this.points[0][0])
    const values = i => this.points.map(p => p[1][i]).filter(x => x !== undefined), top = Math.max(1, ...this.curves.flatMap((x, i) => values(i))) * 1.1
    this.picture.replaceChildren(...[0, 1, 2, 3, 4].map(i => el('line', { x1:0, x2:600, y1:i * 37, y2:i * 37, class:'grid' })),
      ...this.curves.map((curve, i) => el('polyline', { class:'curve c' + i, points:this.points.filter(p => p[1][i] !== undefined).map(p =>
        (600 - (now - p[0]) / span * 600).toFixed(1) + ',' + (148 - p[1][i] / top * 146).toFixed(1)).join(' ') })))
    this.scale.replaceChildren(...[4, 3, 2, 1, 0].map(i => el('span', { text:this.text(this.curves[0], top * i / 4) })))
    const minutes = span / 60000
    this.axis.replaceChildren(...[1, .8, .6, .4, .2, 0].map(x => el('span', { text:x ? minutes * x >= 1 ? Math.round(minutes * x) + ' min' : Math.round(minutes * x * 60) + ' s' : 'now' })))
    this.table.replaceChildren(el('thead', {}, el('tr', {}, ['', 'Current', 'Average', 'Maximum'].map(text => el('th', { text })))),
      el('tbody', {}, this.curves.map((curve, i) => {
        const list = values(i)
        return el('tr', {}, el('th', {}, el('span', { class:'key c' + i }, el('i'), curve.name || curve.value)),
          (list.length ? [list[list.length - 1], list.reduce((a, b) => a + b, 0) / list.length, Math.max(...list)] : ['', '', '']).map(x => el('td', { text:x === '' ? '' : this.text(curve, x) })))
      })))
  }
}

/** Buttons a window offers for a row or for the whole table. */
class Commands {
  /** row(): the message of the row a command is for. done(): called after a change. */
  constructor(page, { row = () => null, rows = null, form = null, done = () => {} } = {}) {
    Object.assign(this, { page, row, rows, form, done })
    this.context = Context.on(page)
  }
  /**
   * Commands of a page in its own order, for the side of a "table", of one "row" or of "settings".
   * Links that carry values of a row stay with the row. Links and commands without a row stay with the table.
   */
  list(place) {
    const found = []
    Model.walk({ c:this.page.c || [] }, n => {
      if (n.type === 'toolbar') return place !== 'row'
      if (n.nonpublic || n.hide || !n.name || n.type === 'contextmenu' && !n.open) return undefined
      const values = n.type === 'contextmenu' ? (n.link || []).length > 0 : !n.global || (n.c || []).length > 0
      if (n.type === 'doit' ? place !== 'row' || values : n.type === 'contextmenu' && (place === 'settings' || values === (place === 'row'))) found.push(n)
      return undefined
    })
    // Above a table the commands of every kind of item come first, in a form those of its own kind.
    const base = this.page.base && new Set(this.page.base.c)
    return place === 'table' && base ? [...found.filter(n => base.has(n)), ...found.filter(n => !base.has(n))] : found
  }
  allowed(n, m) {
    const at = Model.scope(this.page, m || {}, this.context)
    return !['hide', 'gray'].includes(at.state(n))
  }
  async run(n) {
    const row = this.form ? this.form.m : this.row()
    try {
      if (n.type === 'contextmenu') return App.follow(n, row, this.context)
      let data = {}
      if (n.c && n.c.some(Model.isField)) {
        const form = new Form({ ...this.page, c:n.c }, n.c, { isNew:true, marks:false })
        data = await dialog(n.name, form.el, [['Cancel', undefined, 'danger'], [n.ok || 'OK', () => form.collect(), 'primary']])
        if (!data) return
      }
      const targets = this.rows && !n.global ? this.rows() : [row]
      if (n.confirm && !await confirmed(n.confirm, n.name.replace(/\.+$/, ''), 'danger')) return
      for (const m of targets) {
        if (m && !n.global && m[ID] !== undefined) data = { ...data, [ID]:m[ID] }
        await Api.alone(n.path || this.page.path, n.cmd, data)
      }
      Notice.show(n.name.replace(/\.+$/, '') + ': done')
      this.done()
    } catch (error) { Notice.error(error) }
  }
}
