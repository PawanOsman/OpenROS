// Copyright (c) 2026 OpenROS contributors
// SPDX-License-Identifier: MIT
// https://github.com/PawanOsman/OpenROS
// The window descriptions as the page uses them: menu order, tabs that extend others, conditions and columns.
'use strict'

const Model = (() => {
  const LAYOUT = new Set(['tab', 'separator', 'about', 'columnalias', 'cond', 'label', 'toolbar', 'contextmenu', 'gridcell', 'statusbar', 'status',
    'graph', 'graphbox', 'filter', 'preset', 'buttonsep', 'autoset', 'doit', 'table', 'active', 'toggle', 'file', 'networkmap', 'alias',
    'deck', 'object', 'enable', 'comment', 'dynamic', 'invalid', 'flag', 'numflag'])
  const { kids, first } = Values

  /** Nodes in a node, wherever the layout puts them. */
  const inside = n => [...kids(n), ...(n.panes || []).flatMap(p => p.c || [])].filter(x => x && x.type)
  function walk(n, visit) {
    for (const x of inside(n)) if (visit(x) !== false) walk(x, visit)
  }
  const boxes = new Set(['deck', 'object', 'gridcell', 'autoset', 'preset', 'group', 'statusbar'])

  // ---- conditions ----
  let system = {}
  const plainNumber = v => typeof v === 'boolean' ? +v : typeof v === 'string' && /^\d+$/.test(v) ? Number(v) : v
  const truth = v => Array.isArray(v) ? v.length > 0 : v && typeof v === 'object' ? Object.keys(v).length > 0 : !!v
  /** Whether a predicate holds for a value. slot(name) gives the value of a field beside it. */
  // Parts of the system a condition can ask for, and the package each comes with.
  const ADDONS = { ipv6:'routeros', oflow:'openflow', storage:'rose-storage' }
  function holds(p, value, slot = () => undefined) {
    switch (p.type) {
      case 'not': return !holds(p.pred, value, slot)
      case 'or': return p.pred.some(x => holds(x, value, slot))
      case 'and': return p.pred.every(x => holds(x, value, slot))
      case 'slot': return holds(p.pred, slot(p.slot), slot)
      case 'number': return [].concat(p.value).includes(plainNumber(value))
      case 'bool': return truth(value) === !!p.value
      case 'string': return (value ?? '') === p.value
      case 'bitmap': return ((plainNumber(value) || 0) & p.mask) >>> 0 === p.value >>> 0
      case 'numarrayany': return Array.isArray(value) && value.includes(p.value)
      case 'message': return !truth(value)
      case 'arch': return p.value === system.arch
      case 'board': return !p.re && p.value === system.board
      case 'addon': return (system.packages || []).includes(ADDONS[p.value] || p.value)
      case 'supportmsgid': return true
      case 'syscap': return (system.features || []).includes(p.value)
      case 'quickset': return (system.quickset || []).includes(p.bit)
      default: return false // "winbox" and whatever a page cannot know
    }
  }

  // ---- windows ----
  let windows = [], pages = [], generics = new Map(), byPath = new Map()
  const merged = new Map()
  const label = w => w.name || w.title || ''
  const pathKey = path => path.join(',')

  /** Groups of fields: [{tab, c}]. Fields before the first tab form a group without a name. */
  function sections(c) {
    const out = [{ tab:null, c:[] }]
    for (const n of c) n.type === 'tab' ? out.push({ tab:n, c:[] }) : out[out.length - 1].c.push(n)
    // Groups with a priority, such as the traffic of an interface, come after all others.
    return out.filter(s => s.tab || s.c.length).sort((a, b) => (a.tab?.priority ?? 0) - (b.tab?.priority ?? 0))
  }
  /** A tab together with the one it extends. Its fields join the parent's groups and win over fields of the same name. */
  function extend(page) {
    if (merged.has(page)) return merged.get(page)
    let result = page
    const base = page.inherit !== undefined && generics.get(page.inherit)
    if (base && base !== page) {
      const parent = extend(base), own = new Map(), used = new Set()
      walk({ c:page.c || [] }, n => { if (n.name && !['tab', 'contextmenu', 'doit'].includes(n.type)) own.set(n.name, n) })
      const top = new Set(page.c || [])
      const groups = sections(parent.c || []).map(s => ({ tab:s.tab, c:s.c.flatMap(n => {
        const mine = n.name && own.get(n.name)
        if (!mine) return [n]
        // Fields of different meaning can share a name.
        if (!n.nonpublic && !mine.override && mine.id !== n.id) return [n]
        // A hidden field of the parent only reserves the name. A visible one keeps its place.
        if (n.nonpublic || !top.has(mine)) return []
        used.add(mine)
        return [mine]
      }) }))
      for (const s of sections(page.c || [])) {
        const c = s.c.filter(n => !used.has(n)), name = s.tab && s.tab.name
        const at = groups.find(g => s.tab ? g.tab && g.tab.name === name : !g.tab)
        if (at) at.c.push(...c)
        else if (!s.tab && groups[0]) groups[0].c.push(...c)
        else groups.push({ tab:s.tab, c })
      }
      result = { ...parent, ...page, path:page.path || parent.path, base:parent, typeon:page.typeon || parent.typeon,
        c:groups.flatMap(g => g.tab ? [g.tab, ...g.c] : g.c) }
      for (const key of ['generic', 'hide', 'nonpublic', 'title', 'pred', 'nonaddable', 'ro', 'typevalue', 'colors', 'highlight']) if (!(key in page)) delete result[key]
      if (!('ro' in page) && parent.ro) result.ro = parent.ro
    }
    merged.set(page, result)
    return result
  }
  const allowed = x => !x.pred || holds(x.pred)

  function load(data) {
    system = data.system || {}
    merged.clear()
    windows = data.windows.map((w, i) => ({ ...w, index:i, c:(w.c || []).filter(allowed) })).filter(w => allowed(w))
    pages = windows.flatMap(w => w.c.map(page => ({ page, window:w })))
    generics = new Map(pages.filter(x => x.page.generic !== undefined).map(x => [x.page.generic, x.page]))
    byPath = new Map()
    for (const { page, window } of pages) {
      const full = extend(page)
      full.window = window
      if (full.path) byPath.set(pathKey(full.path), [...(byPath.get(pathKey(full.path)) || []), full])
    }
  }

  /** The menu: [{name, group, icon, prio, items}] in the order of the original. */
  const TOP = ['PPP', 'Bridge', 'Switch', 'OpenFlow', 'IP', 'IPv6', 'MPLS', 'TR069', 'Dot1X', 'Files', 'Log', 'RADIUS', 'IoT', 'Tools', 'Container', 'App']
  function menu() {
    const groups = new Map(), top = []
    for (const w of windows) {
      if (!w.name || w.nonpublic || !tabs(w).length && !w.c.some(x => ['alias', 'termopen', 'doit'].includes(x.type))) continue
      const entry = { name:w.name, window:w, prio:w.prio ?? 500, icon:w.icon }
      if (!w.group) top.push(entry)
      else {
        if (!groups.has(w.group)) {
          groups.set(w.group, { name:w.group, items:[], prio:500 })
          top.push(groups.get(w.group))
        }
        const g = groups.get(w.group)
        g.items.push(entry)
        g.prio = Math.min(...g.items.map(x => x.prio))
        g.icon = g.icon ?? w.groupIcon
      }
    }
    // Entries of one priority have a fixed order. Others that share one follow by name.
    const at = x => { const i = TOP.indexOf(x.name); return i < 0 ? TOP.length : i }
    const order = (a, b) => a.prio - b.prio || at(a) - at(b) || (a.name < b.name ? -1 : a.name > b.name ? 1 : 0)
    const level = (a, b) => a.name < b.name ? -1 : a.name > b.name ? 1 : 0
    for (const g of groups.values()) g.items.sort(level)
    return top.sort(order)
  }
  /** Tabs a window shows in its tab bar. */
  function tabs(w) {
    const list = w.c.map(extend).filter(t => !t.hide && !t.nonpublic), named = list.filter(t => t.title)
    // A table without a title only gives names to the fields of other tabs.
    return named.length ? named : list.length || w.c.length !== 1 ? list : w.c.map(extend)
  }
  const title = t => t.title || t.name || ''
  /** A window by its group and name. Windows whose conditions differ can share a name; load() kept one. */
  const find = (group, name) => windows.find(w => label(w) === name && (w.group || '') === (group || '') && !w.nonpublic) ||
    windows.find(w => label(w) === name && (w.group || '') === (group || ''))
  function findTab(w, name) {
    const all = w.c.map(extend)
    return all.find(t => title(t) === name) || all.find(t => t.name === name)
  }
  const pagesAt = path => byPath.get(pathKey(path)) || []

  // ---- fields ----
  const isField = n => !LAYOUT.has(n.type) && !!Values.handler(n)
  /** A field, a mark or a condition by name, also inside other fields. */
  const slots = new WeakMap()
  const named = page => {
    let map = slots.get(page)
    if (!map) {
      map = new Map()
      map.rules = new Map()
      const add = n => {
        if (n.type === 'cond') return map.rules.has(n.name) || map.rules.set(n.name, n)
        const key = n.name || (MARKS[n.type] || n.type === 'numflag' ? n.type : '')
        const old = map.get(key)
        if (key && !['tab', 'separator', 'label', 'doit', 'contextmenu'].includes(n.type) &&
            (!old || old.type === 'columnalias' || old.type === 'alias')) map.set(key, n)
      }
      const parts = [{ c:page.c }, { c:page.request || [] }, { c:(page.request || []).flatMap(inside) }]
      for (const part of parts) walk({ c:part.c || [] }, add)
      slots.set(page, map)
    }
    return map
  }
  /** The field of that name, or the condition when no field has it. */
  const slot = (page, name) => named(page).get(name) || named(page).rules.get(name)
  /** What "on" names: a condition, or a field that has to be on. */
  const rule = (page, name) => named(page).rules.get(name) || named(page).get(name)
  /** The plain value a condition compares: inside "is set" and "is not" wrappers, as it is in the message. */
  function raw(n, m, c) {
    if (MARKS[n.type] && !n.id) return m[MARKS[n.type]]
    if (n.type === 'opt' || n.type === 'not' && kids(n).length) {
      return Values.get(n, m, c) === undefined ? undefined : raw(first(n), m, c)
    }
    const v = Values.get(n, m, c)
    if (v === undefined) return undefined
    if (n.type === 'union') return raw(n.c[v.i], m, c)
    return n.id && !['bool', 'flag', 'not', 'group'].includes(n.type) ? m[n.id] : n.type === 'group' ? true : v
  }

  /** Conditions of one page for one message. */
  /** Whether a form never shows this. An optional field that hides is only no column. */
  const unseen = n => !!n.nonpublic || !!n.hide && n.type !== 'opt'

  function scope(page, m, c, saved) {
    const cache = new Map()
    const at = { value, met, state, pane, holds:p => holds(p, undefined, value) }
    function value(name) {
      const n = slot(page, name)
      // An item that is being made has the number 0.
      if (!n) return name === 'id' ? m.ufe0001 || 0 : undefined
      const v = n.type === 'cond' ? met(name) : n.type === 'toggle' ? !!(c.modes && c.modes[n.name]) : raw(n, m, c)
      if (v !== undefined || !n.nonpublic && !n.ro) return v
      return n.def === undefined && n.nonpublic && n.type === 'number' ? 0 : n.def
    }
    function met(name) {
      if (cache.has(name)) return cache.get(name)
      const n = rule(page, name)
      let result
      if (!n) result = true
      else if (n.type === 'cond') {
        cache.set(name, false) // A condition that asks for itself has no better answer.
        const part = x => x.pred ? holds(x.pred, x.on === undefined ? undefined : value(x.on), value) : x.on === undefined || met(x.on)
        const list = (n.c || []).filter(x => x && !x.type)
        result = n.oron ? list.some(part) : list.every(part)
      } else {
        const v = value(name)
        result = v === true || v !== false && v !== undefined && !(v === NONE && n.def === NONE) && (n.type !== 'message' || truth(v))
      }
      cache.set(name, result)
      return result
    }
    /** 'show', 'gray', 'read' or 'hide' */
    function state(n) {
      if (unseen(n)) return 'hide'
      if (n.on === undefined || met(n.on)) return n.ro ? 'read' : 'show'
      const why = rule(page, n.on)
      if (!why || why.type !== 'cond') return 'gray'
      return why.hide || why.hidedynamicly ? 'hide' : why.makero ? 'read' : 'gray'
    }
    function pane(n) {
      const v = n.selon !== undefined && plainNumber(value(n.selon))
      return n.panes.filter(p => p.on !== undefined ? met(p.on) : n.selon === undefined || !p.vals || p.vals.includes(v))
    }
    return at
  }

  // ---- tables ----
  const everything = page => {
    const all = []
    walk({ c:page.c || [] }, n => { all.push(n) })
    return all
  }
  /** Whether a condition depends on the row, and not only on the device. */
  function varies(page, name, seen = new Set()) {
    const n = rule(page, name)
    if (!n || n.type !== 'cond' || seen.has(name)) return !!n || name === 'id'
    seen.add(name)
    const test = p => !!p && (Array.isArray(p.pred) ? p.pred.some(test) : p.type === 'slot' ? varies(page, p.slot, seen) : test(p.pred))
    return test(n.pred) || [n, ...(n.c || [])].some(x => x.on !== undefined && varies(page, x.on, seen) || test(x.pred))
  }
  /**
   * Columns a table shows at first and all it can show. What a page takes over from another one comes first,
   * and each of both parts ends with its counters. Two fields of one name are two columns.
   */
  function columns(page) {
    const found = new Map(), device = scope(page, {}, { names:() => new Map() })
    let level = 0
    const absent = n => n.on !== undefined && rule(page, n.on) && !varies(page, n.on) && !device.met(n.on)
    const add = (n, node) => {
      // A width of -1 stretches the field in the form and gives it no column.
      const label = n.name || n.title, width = n.width === 0xFFFFFFFF ? 0 : n.width, old = found.get(label)
      if (!label || old && old.width && !width) return
      const name = old && old.width ? label + ' 2' : label
      const unit = n.postfix || node.postfix || ''
      found.set(name, { name, label, title:unit ? label + ' (' + unit + ')' : label, node, width, level, last:!!n.lastcol, sortbyvalue:node.sortbyvalue })
    }
    const visit = n => {
      if (n.nonpublic || n.hide || absent(n)) return
      if (n.type === 'columnalias') {
        const target = everything(page).find(x => x.name === n.name && x !== n && isField(x))
        if (target) add(n, target)
      } else if (boxes.has(n.type) && !['group', 'statusbar'].includes(n.type) || n.type === 'tuple' && n.separate && n.c.some(x => x.width)) inside(n).forEach(visit)
      else if (n.type === 'comment' || !isField(n)) return
      else add(n, n)
    }
    const line = [], live = new Map((page.c || []).map(n => [n, n])), done = new Set()
    for (let t = page; t; t = t.base) line.unshift(pages.find(x => extend(x.page) === t).page)
    for (const n of page.c || []) if (isField(n) && n.name) live.set(n.name, n)
    for (const part of line) {
      level++
      // A field that a later page describes anew keeps the place it had.
      for (const own of part.c || []) {
        const n = live.get(own) || isField(own) && live.get(own.name)
        if (n && !done.has(n)) { done.add(n); visit(n) }
      }
    }
    const all = [...found.values()].filter(x => !['multilinestring', 'script', 'secret', 'password', 'packet'].includes(x.node.type) || x.width)
    const shown = all.some(x => x.width) ? all.filter(x => x.width) : all.slice(0, 10)
    return { all, shown:[...shown].sort((a, b) => a.level - b.level || a.last - b.last).map(x => x.name) }
  }
  /** Letters in front of a row, with what each means. */
  function flags(page, m) {
    const out = []
    const add = (letter, name) => { if (letter && !out.some(x => x[0] === letter && x[1] === name)) out.push([letter, name]) }
    if (m[MARKS.enable]) add('X', 'disabled')
    for (const n of page.c || []) {
      if (n.type === 'dynamic' && m[MARKS.dynamic]) add('D', 'dynamic')
      else if (n.type === 'invalid' && m[MARKS.invalid]) add('I', 'invalid')
      else if (n.type === 'flag' && n.hint && Values.get(n, m)) add(n.hint, n.name || '')
      else if (n.type === 'numflag') {
        const v = n.band ? m[n.id] & n.band : m[n.id]
        const hit = n.c && !Array.isArray(n.c) ? n.c[v] : undefined
        if (hit) add(hit[1], hit[0])
      }
    }
    return out
  }
  /** The states a form shows above its fields: [name, on]. Marks that only some rows carry show when they are on. */
  function states(page, m, c, fresh = false) {
    // A new item has its first state.
    const now = n => m[n.id] === undefined && fresh ? 0 : m[n.id]
    const out = [], add = (name, on) => { if (name && !out.some(x => x[0] === name)) out.push([name, on]) }
    for (const n of page.c || []) {
      if (n.nonpublic || n.hide) continue
      if (n.type === 'statusbar') for (const x of n.c || []) {
        const first = fresh && x.values && m[x.id] === undefined
        const text = first ? x.opt ? (Values.choices(x.values, c, m)[0] || [])[1] : Values.text(x, { ...m, [x.id]:0 }, c) || 'unknown' : Values.text(x, m, c)
        if (text) add((x.name ? x.name + ':' : '') + text, true)
      } else if (n.type === 'dynamic') { if (m[MARKS.dynamic]) add('dynamic', true) } else if (n.type === 'invalid') add('invalid', !!m[MARKS.invalid])
      else if (n.type === 'flag' && n.name) {
        const on = n.val !== undefined && fresh ? now(n) === n.val : !!Values.get(n, m, c)
        if (on || !n.band) add(n.name, on)
      } else if (n.type === 'numflag') {
        const hit = n.c && !Array.isArray(n.c) ? n.c[n.band ? now(n) & n.band : now(n)] : undefined
        if (hit) add(hit[0], true)
      }
    }
    return out
  }
  const has = (page, type) => (page.c || []).some(n => n.type === type)

  /** The tab that describes a row: the most specific one whose type value the row carries. */
  function pageFor(page, m) {
    let best = page
    const at = page.typeon && slot(page, page.typeon)
    if (!at) return page
    for (const t of family(page)) if (t.typevalue !== NONE && depth(t) >= depth(best) && fits(t, m)) best = t
    return best
  }
  const depth = t => t.base ? 1 + depth(t.base) : 0
  /** Every tab that extends a tab, also through others, and has a type value. */
  const families = new WeakMap()
  function family(page) {
    if (!families.has(page)) {
      const above = t => t.base ? [t.base, ...above(t.base)] : []
      families.set(page, pages.map(x => extend(x.page)).filter(t => t.typevalue !== undefined && above(t).includes(page)))
    }
    return families.get(page)
  }
  /** Whether a row belongs to a tab, by the type values of the tab and of those it extends. */
  function fits(t, m) {
    if (!t.base) return true
    if (t.typevalue !== undefined && t.typevalue !== NONE) {
      const n = slot(t.base, t.base.typeon)
      if (n && n.id && m[n.id] !== t.typevalue) return false
    }
    if (t.typevalue === NONE && t.base) {
      // A tab for a family, such as every PPP interface: rows of any tab that extends it.
      return family(t).some(x => x.typevalue !== NONE && fitsAbove(x, t, m)) && fits(t.base, m)
    }
    return fits(t.base, m)
  }
  function fitsAbove(t, top, m) {
    for (let x = t; x !== top; x = x.base) {
      const n = slot(x.base, x.base.typeon)
      if (x.typevalue !== undefined && x.typevalue !== NONE && n && n.id && m[n.id] !== x.typevalue) return false
    }
    return true
  }
  /** Tabs a new item of a table can have: the tab itself, or those that extend it. */
  function creatable(page) {
    if (page.ro) return []
    const own = page.nonaddable || page.type !== 'map' ? [] : [page]
    if (page.generic === undefined) return own
    return [...own, ...family(page).filter(t => !t.nonaddable && !t.ro && t.type === 'map' && t.typevalue !== NONE && title(t))]
  }
  /** The type fields a new item of a tab starts with. */
  function typing(page) {
    const m = {}
    for (let t = page; t && t.base; t = t.base) {
      const n = slot(t.base, t.base.typeon)
      if (n && n.id && t.typevalue !== undefined && t.typevalue !== NONE && m[n.id] === undefined) m[n.id] = t.typevalue
    }
    return m
  }
  /** What the "Type" column of a table of several kinds says. */
  function kind(page, m) {
    const t = pageFor(page, m)
    return t === page && !page.base ? '' : title(t)
  }
  /** A name for one row, as tabs define it: a field, or two fields with a separator. */
  function nameOf(page, m, c) {
    const part = spec => {
      if (!spec) return ''
      if (typeof spec === 'object') return [part(spec.first), part(spec.second)].filter(Boolean).join(spec.sep || ' ')
      const n = slot(page, spec)
      return n && n.type !== 'cond' ? Values.text(n, m, c) : ''
    }
    return part(page.nameval) || m.sfe0010 || ''
  }

  return { load, menu, tabs, title, label, find, findTab, pagesAt, slot, scope, holds, columns, flags, states, unseen, has, isField, inside, walk, sections, pageFor, fits,
    creatable, typing, kind, nameOf, raw, boxes, extend, get system() { return system }, get windows() { return windows } }
})()
