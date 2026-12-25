// Copyright (c) 2026 OpenROS contributors
// SPDX-License-Identifier: MIT
// https://github.com/PawanOsman/OpenROS
// Editors for the value types. An editor changes a message in place, so the message always is what the form shows.
'use strict'

const Fields = (() => {
  const { kids, first, clone, isList, item } = Values
  let serial = 0, open = false // Whether passwords show their text.

  /** Every identifier a field keeps something in. */
  function spots(n, found = []) {
    for (const key of ['id', 'maskid', 'highid', 'idhigh', 'portid', 'optid', 'oid', 'id2']) if (typeof n[key] === 'string') found.push(n[key])
    if (!isList(n) || n.type === 'multituple') kids(n).forEach(x => spots(x, found))
    if (n.type === 'addr' && !n.id) found.push(...Object.values(ADDRESS))
    return found
  }
  const wipe = (n, m) => spots(n).forEach(id => { delete m[id] })
  /** The part of a message that belongs to one field, in one fixed form. */
  function part(n, m, c) {
    const out = {}
    Values.put(n, Values.get(n, m, c), out, c)
    return out
  }

  const texty = new Set(['string', 'number', 'integer', 'bignumber', 'fixedpoint', 'decimal', 'bigdecimal', 'unit', 'bigunit', 'bytes', 'bigbytes', 'kbytes',
    'bitrate', 'bigbitrate', 'as', 'interval', 'clocktime', 'clockdate', 'dateandtime', 'timezone', 'ipaddr', 'ip6addr', 'netmask', 'macaddr', 'raw', 'network',
    'network6', 'macnetwork', 'addr', 'numberrange', 'integerrange', 'numberrangelist', 'version', 'community'])
  const NUMERIC = new Set(['number', 'integer', 'as'])

  /** One text box for any type that reads and writes as text. */
  function textbox(n, m, c, changed, more = {}) {
    const id = 'list' + ++serial
    const choices = () => {
      const found = n.values ? Values.choices(n.values, c, m) : []
      if (n.type === 'union') n.c.forEach(x => { if (x.values) found.push(...Values.choices(x.values, c, m)) })
      if (n.type === 'addr') for (const [key, row] of c.names(SCOPE)) if ((n.allow || '').includes('i')) found.push([key, row.name])
      return found.map(x => String(x[1])).filter((x, i, all) => x && all.indexOf(x) === i)
    }
    const size = more.inline ? Math.max(8, Math.min(26, Math.round((n.width || 110) / 7))) : undefined
    const input = el('input', { type:'text', autocomplete:'off', spellcheck:'false', placeholder:n.inote, size, inputmode:NUMERIC.has(n.type) && n.radix !== 16 && !n.values ? 'numeric' : undefined })
    const list = el('datalist', { id })
    const offers = n.values || n.type === 'addr' || n.type === 'union' && n.c.some(x => x.values)
    let bad = ''
    const read = () => {
      const s = input.value
      try {
        const v = s === '' && n.type !== 'string' ? undefined : Values.parse(n, s, c, m)
        wipe(n, m)
        if (v !== undefined) Values.put(n, v, m, c)
        bad = ''
      } catch (error) { bad = error.message }
      input.setCustomValidity(bad)
      input.toggleAttribute('aria-invalid', !!bad)
      input.title = bad
      changed()
    }
    input.addEventListener('input', read)
    const sync = () => {
      if (offers) {
        const names = choices()
        if (names.join('\n') !== list.shown) {
          list.shown = names.join('\n')
          list.replaceChildren(...names.map(value => el('option', { value })))
        }
      }
      if (bad || document.activeElement === input) return
      const v = Values.get(n, m, c), s = v === undefined ? '' : Values.show(n, v, c, m)
      if (input.value !== s) input.value = s
    }
    if (offers) input.setAttribute('list', id)
    return { el:offers ? el('span', { class:'combo' }, input, list) : input, sync, error:() => bad, focus:input }
  }

  function dropdown(n, m, c, changed, more) {
    const select = el('select')
    const custom = kids(n).length > 0
    if (custom) return textbox(n, m, c, changed, more)
    select.addEventListener('change', () => {
      wipe(n, m)
      if (select.value !== '') Values.put(n, n.id[0] === 'b' ? select.value === '1' : Number(select.value), m, c)
      changed()
    })
    const sync = () => {
      const list = Values.choices(n.values, c, m), v = Values.get(n, m, c), at = v === undefined ? undefined : +v
      list.sort((a, b) => String(a[1]).localeCompare(String(b[1]), undefined, { numeric:true, sensitivity:'base' }))
      if (at !== undefined && !list.some(x => x[0] === at)) {
        const name = Values.show(n, v, c, m)
        if (name || at !== NONE) list.unshift([at, name || String(at)])
      }
      if (at === undefined || n.opt || !list.length) list.unshift(['', ''])
      const text = JSON.stringify(list)
      if (text !== select.shown) {
        select.shown = text
        select.replaceChildren(...list.map(([value, name]) => el('option', { value:String(value), text:name === '' && value === '' ? '—' : String(name) })))
      }
      const value = at === undefined ? '' : String(at)
      if (select.value !== value && document.activeElement !== select) select.value = value
    }
    return { el:select, sync, focus:select }
  }

  function radios(n, m, c, changed) {
    const name = 'radio' + ++serial, box = el('span', { class:'choices', role:'radiogroup' })
    let shown = ''
    const sync = () => {
      // A value without a name is one that nobody can choose.
      const list = Values.choices(n.values, c, m).filter(([, text]) => text), at = Values.get(n, m, c)
      if (JSON.stringify(list) !== shown) {
        shown = JSON.stringify(list)
        box.replaceChildren(...list.map(([value, text]) => el('label', {}, el('input', { type:'radio', name, value:String(value), change:() => {
          wipe(n, m)
          Values.put(n, n.id[0] === 'b' ? !!value : value, m, c)
          changed()
        } }), text)))
      }
      for (const input of box.querySelectorAll('input')) input.checked = at !== undefined && Number(input.value) === +at
    }
    return { el:box, sync }
  }

  function toggle(n, m, c, changed) {
    const input = el('input', { type:'checkbox', change:() => { Values.put(n, input.checked, m, c); changed() } })
    return { el:input, sync:() => { input.checked = !!Values.get(n, m, c) }, focus:input }
  }

  function checks(n, m, c, changed) {
    const box = el('span', { class:'choices' })
    const own = n.type === 'multibits' ? clone(first(n), { id:n.id, type:'set', values:first(n).values }) : n
    let shown = ''
    const sync = () => {
      const list = Values.choices(own.values, c, m), now = new Set(Values.get(own, m, c) || [])
      if (JSON.stringify(list) !== shown) {
        shown = JSON.stringify(list)
        box.replaceChildren(...list.map(([value, text]) => el('label', {}, el('input', { type:'checkbox', value:String(value), change:e => {
          const at = new Set(Values.get(own, m, c) || [])
          e.target.checked ? at.add(value) : at.delete(value)
          Values.put(own, [...at], m, c)
          changed()
        } }), text)))
      }
      for (const input of box.querySelectorAll('input')) input.checked = now.has(Number(input.value))
    }
    return { el:box, sync }
  }

  /** Bits that are wanted, unwanted, or left open. */
  function tristates(n, m, c, changed) {
    const box = el('span', { class:'choices' }), STATES = ['any', 'yes', 'no']
    const array = n.type === 'multitristatearray'
    let shown = ''
    const state = (v, bit) => !v ? 0 : array ? v[0].includes(bit) ? 1 : v[1].includes(bit) ? 2 : 0 : v[1] >>> bit & 1 ? v[0] >>> bit & 1 ? 1 : 2 : 0
    const sync = () => {
      const list = Values.choices(first(n).values, c, m), v = Values.get(n, m, c)
      if (JSON.stringify(list) !== shown) {
        shown = JSON.stringify(list)
        box.replaceChildren(...list.map(([bit, text]) => press('', e => {
          const old = Values.get(n, m, c) || (array ? [[], []] : [0, 0]), next = (state(old, bit) + 1) % 3
          if (array) {
            const lists = old.map(x => x.filter(i => i !== bit))
            if (next) lists[next - 1].push(bit)
            Values.put(n, lists, m, c)
          } else {
            const size = 2 ** bit, clear = x => (x & ~size) >>> 0
            Values.put(n, [(clear(old[0]) + (next === 1 ? size : 0)) >>> 0, (clear(old[1]) + (next ? size : 0)) >>> 0], m, c)
          }
          sync()
          changed()
        }, 'tristate', { 'data-bit':bit, 'data-name':text })))
      }
      for (const b of box.children) {
        const at = state(v, Number(b.dataset.bit))
        b.dataset.state = STATES[at]
        b.textContent = (at === 2 ? '! ' : '') + b.dataset.name
        b.setAttribute('aria-label', b.dataset.name + ': ' + STATES[at])
      }
    }
    return { el:box, sync }
  }

  function area(n, m, c, changed) {
    const input = el('textarea', { rows:n.lines || (n.type === 'script' ? 14 : 5), spellcheck:'false', class:n.mono || n.type === 'script' ? 'mono' : '' })
    input.addEventListener('input', () => { m[n.id] = input.value; changed() })
    const sync = () => {
      const s = m[n.id] ?? ''
      if (document.activeElement !== input && input.value !== s) input.value = s
    }
    return { el:input, sync, focus:input }
  }

  function secret(n, m, c, changed) {
    const input = el('input', { type:open ? 'text' : 'password', autocomplete:'new-password', size:n.cols, 'data-secret':'' })
    input.addEventListener('input', () => { if (input.value) m[n.id] = input.value; else delete m[n.id]; changed() })
    // The router never sends a secret back, so an empty box says nothing about the stored one.
    return { el:input, focus:input, sync:() => {
      input.placeholder = c.isNew ? '' : 'unchanged'
      if (m[n.id] === undefined && document.activeElement !== input) input.value = ''
    } }
  }
  /** Show the text of all password fields, or dots. */
  function reveal(value) {
    open = value
    for (const input of document.querySelectorAll('[data-secret]')) input.type = open ? 'text' : 'password'
  }

  /** A button that adds a value that can be left out, or takes it away. */
  function adder(name, work) {
    const b = press('+', () => work(b.textContent === '+'), 'step')
    b.show = on => { b.textContent = on ? '−' : '+'; b.setAttribute('aria-label', (on ? 'Clear ' : 'Set ') + (name || 'this value')) }
    b.show(false)
    return b
  }
  /** Opens and closes the fields of a group, which stand below it like all others. */
  function folder(name, work) {
    const b = press('', () => work(!b.classList.contains('open')), 'step fold')
    b.show = on => { b.classList.toggle('open', on); b.setAttribute('aria-expanded', String(on)); b.setAttribute('aria-label', (on ? 'Clear ' : 'Set ') + name) }
    b.show(false)
    return b
  }
  /** A field that can be left out: a button in front of its editor. */
  function optional(n, m, c, changed, more) {
    const inner = first(n), body = edit(inner, m, c, changed, more)
    let on
    const set = () => {
      if (n.id) m[n.id] = !n.inv
      if (Values.get(inner, m, c) === undefined) {
        const v = Values.initial(inner, c)
        if (v !== undefined) Values.put(inner, v, m, c)
      }
    }
    const flip = adder(n.name, value => {
      on = value
      if (on) set()
      else { wipe(n, m); if (n.id) m[n.id] = !!n.inv }
      sync()
      changed()
      if (on && body.focus) body.focus.focus()
    })
    const sync = fresh => {
      const now = Values.get(n, m, c) !== undefined
      if (on === undefined || fresh || now) on = now
      flip.show(on)
      body.el.hidden = !on
      if (on) body.sync(fresh)
    }
    return { el:el('span', { class:'optional' }, flip, body.el), sync, focus:flip, error:() => !on ? '' : body.error && body.error() || (texty.has(inner.type === 'not' && kids(inner).length ? first(inner).type : inner.type) && Values.get(inner.type === 'not' && kids(inner).length ? first(inner) : inner, m, c) === undefined ? 'Enter a value' : '') }
  }

  function negatable(n, m, c, changed, more) {
    if (!kids(n).length) return toggle(n, m, c, changed)
    const body = edit(first(n), m, c, changed, more)
    const flip = press('!', () => { m[n.id] = !m[n.id]; sync(); changed() }, 'negate', { 'aria-label':'Match everything else', title:'Match everything except this value' })
    const sync = fresh => {
      if (m[n.id] === undefined && Values.get(first(n), m, c) !== undefined) m[n.id] = false
      flip.setAttribute('aria-pressed', String(!!m[n.id]))
      body.sync(fresh)
    }
    return { el:el('span', { class:'optional' }, flip, body.el), sync, focus:body.focus, error:body.error }
  }

  function row(n, m, c, changed, more) {
    const parts = n.c.filter(x => !x.nonpublic && !x.hide).map(x => x.type === 'toolbar' ? { el:more.toolbar ? more.toolbar(x) : el('span'), sync() {} }
      : edit(x, m, c, changed, { ...more, inline:true }))
    const nodes = n.c.filter(x => !x.nonpublic && !x.hide)
    const sep = n.sep && n.sep.trim() ? n.sep.trim() : ''
    const box = el('span', { class:'inline' }, parts.flatMap((p, i) => {
      const name = nodes[i].inote || nodes[i].title || nodes[i].name
      if (name && p.focus) p.focus.setAttribute('aria-label', name)
      return [i && sep ? el('span', { class:'sep', text:sep }) : null, p.el, nodes[i].postfix ? el('span', { class:'unit', text:nodes[i].postfix }) : null]
    }))
    return { el:box, sync:fresh => parts.forEach(p => p.sync(fresh)), focus:parts[0] && parts[0].focus, error:() => parts.map(p => p.error ? p.error() : '').find(Boolean) || '' }
  }

  function group(n, m, c, changed, more) {
    const parts = n.c.filter(x => !x.nonpublic && !x.hide && Model.isField(x)).map(x => [x, edit(x, m, c, changed, more)])
    const box = el('div', { class:'fieldset' }, parts.map(([x, p]) => labelled(x, p)))
    // A group without a mark of its own is open while one of its fields has a value, or somebody opened it.
    let own = null
    const on = () => n.id ? !!m[n.id] : own ?? parts.some(([x]) => Values.get(x, m, c) !== undefined)
    const flip = folder(n.name || 'this group', value => {
      if (n.id) m[n.id] = value
      else own = value
      sync()
      if (n.id) changed()
    })
    const sync = fresh => { flip.show(on()); box.hidden = !on(); if (on()) parts.forEach(p => p[1].sync(fresh)) }
    return { el:flip, below:box, sync, focus:flip, error:() => on() ? parts.map(p => p[1].error ? p[1].error() : '').find(Boolean) || '' : '' }
  }

  /** A list of values, each with its own editor. */
  function several(n, m, c, changed, more) {
    const one = item(n), box = el('span', { class:'several' }), rows = []
    const add = press('+', () => {
      const message = {}, v = Values.initial(one, c)
      if (v !== undefined) Values.put(one, v, message, c)
      append(message)
      write()
      const at = rows[rows.length - 1].body.focus
      if (at) at.focus()
    }, 'step', { 'aria-label':'Add a value to ' + (n.name || 'the list') })
    // The button that adds stands after the last value.
    const settle = () => {
      const last = rows[rows.length - 1]
      ;(last ? last.el : box).append(add)
      add.disabled = !!n.max && rows.length >= n.max
    }
    function append(message) {
      const body = edit(one, message, c, write, more)
      const line = { message, body, el:el('span', { class:'line' }, body.el, press('−', () => {
        rows.splice(rows.indexOf(line), 1)
        settle()
        line.el.remove()
        write()
      }, 'step', { 'aria-label':'Remove this value' })) }
      rows.push(line)
      box.append(line.el)
      settle()
      body.sync(true)
    }
    function write() {
      const full = rows.filter(x => Values.get(one, x.message, c) !== undefined).map(x => x.message)
      wipe(n, m)
      if (full.length || !n.optid) Values.put(n, full, m, c)
      else m[n.optid] = false
      changed()
    }
    const sync = fresh => {
      const list = Values.get(n, m, c) || []
      const same = rows.filter(x => Values.get(one, x.message, c) !== undefined).map(x => x.message)
      if (fresh || JSON.stringify(list) !== JSON.stringify(same)) {
        rows.splice(0).forEach(x => x.el.remove())
        list.forEach(x => append({ ...x }))
      } else rows.forEach(x => x.body.sync())
      settle()
    }
    settle()
    return { el:box, sync, focus:add, error:() => rows.map(x => x.body.error && x.body.error() || (Values.get(one, x.message, c) === undefined ? 'Enter a value' : '')).find(Boolean) || '' }
  }

  /** A value that cannot be changed. */
  function fixed(n, m, c) {
    if (n.type === 'numbar') return bar(n, m, c)
    const long = ['multilinestring', 'script', 'packet', 'stringarray'].includes(n.type)
    const box = el(long ? 'pre' : 'output', { class:long ? 'mono block' : '' })
    const sync = () => {
      const s = ['secret', 'password'].includes(n.type) ? '' : n.type === 'stringarray' ? (m[n.id] || []).join('\n') : Values.text(n, m, c)
      if (box.textContent !== s) box.textContent = s
      box.toggleAttribute('data-empty', !s)
    }
    return { el:box, sync, fixed:true }
  }

  function bar(n, m, c) {
    const fill = el('span'), text = el('output'), box = el('span', { class:'meter' }, el('span', { class:'track' }, fill), text)
    return { el:box, fixed:true, sync:() => {
      const v = Values.get(n, m, c), at = v === undefined ? 0 : Values.number(Values.signed(n, v))
      const hit = (n.colors || []).find(x => at < Values.signed({ id:'u0' }, x.level)) || {}
      fill.style.setProperty('width', Math.max(0, Math.min(100, at / (n.max || 100) * 100)) + '%')
      if (hit.color) fill.style.setProperty('background', hit.color)
      text.textContent = Values.text(n, m, c) + (hit.label && v !== undefined ? ' ' + hit.label : '')
      box.toggleAttribute('data-empty', v === undefined)
    } }
  }

  function edit(n, m, c, changed, more = {}) {
    if (n.ro || more.fixed) return fixed(n, m, c)
    if (isList(n)) return several(n, m, c, changed, more)
    switch (n.type) {
      case 'opt': return optional(n, m, c, changed, more)
      case 'not': return negatable(n, m, c, changed, more)
      case 'bool': return toggle(n, m, c, changed)
      case 'enm': return n.radio ? radios(n, m, c, changed) : dropdown(n, m, c, changed, more)
      case 'set': case 'multibits': return checks(n, m, c, changed)
      case 'multitristate': case 'multitristatearray': return tristates(n, m, c, changed)
      case 'multilinestring': case 'script': return area(n, m, c, changed)
      case 'secret': case 'password': return secret(n, m, c, changed)
      case 'tuple': return row(n, m, c, changed, more)
      case 'group': return group(n, m, c, changed, more)
      case 'union':
        // Parts that are not plain text, such as a pair of fields, need their own editor.
        return n.c.every(x => texty.has(x.type) || x.type === 'enm') ? textbox(n, m, c, changed, more) : alternatives(n, m, c, changed, more)
      default: return texty.has(n.type) ? textbox(n, m, c, changed, more) : fixed(n, m, c)
    }
  }

  /** A choice between forms of a value, when one text box cannot hold them all. */
  function alternatives(n, m, c, changed, more) {
    const parts = n.c.map(x => edit(x, m, c, changed, more))
    const names = n.c.map((x, i) => x.name || x.inote || ({ enm:'From a list', ipaddr:'IPv4 address', ip6addr:'IPv6 address', string:'Text', bignumber:'Number', number:'Number' }[x.type] || 'Form ' + (i + 1)))
    let at = 0
    const select = el('select', { change:() => { at = select.selectedIndex; wipe(n, m); show(true); changed() } }, names.map(text => el('option', { text })))
    const show = fresh => { select.selectedIndex = at; parts.forEach((p, i) => { p.el.hidden = i !== at }); parts[at].sync(fresh) }
    return { el:el('span', { class:'inline' }, select, parts.map(p => p.el)), focus:select, error:() => parts[at].error ? parts[at].error() : '', sync:fresh => {
      const v = Values.get(n, m, c)
      if (v) at = v.i
      show(fresh)
    } }
  }

  function labelled(n, p, c) {
    const text = n.title || n.name || ''
    const id = 'field' + ++serial
    if (p.focus && !p.focus.id) p.focus.id = id
    const name = p.focus ? el('label', { for:p.focus.id, text }) : el('span', { class:'label', text })
    return el('div', { class:'field' }, name, el('div', { class:'value' }, p.el, n.postfix && !p.fixed ? el('span', { class:'unit', text:n.postfix }) : null), p.below || null)
  }

  /** Fields that can be left out show in another color once they have a value. */
  const chosen = n => n.type === 'opt' || isList(n) && n.type !== 'multituple' || n.type === 'group' && !!n.id
  return { edit, labelled, part, wipe, spots, chosen, reveal, get open() { return open } }
})()
