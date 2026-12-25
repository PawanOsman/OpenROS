// Copyright (c) 2026 OpenROS contributors
// SPDX-License-Identifier: MIT
// https://github.com/PawanOsman/OpenROS
// Elements, dialogs, and the calls to the router. Every value from the router becomes text, never markup.
'use strict'

/** An element. Functions become listeners, "class", "text" and "style" are special, the rest are attributes. */
function el(tag, props = {}, ...children) {
  const node = tag === 'svg' || el.svg.has(tag) ? document.createElementNS('http://www.w3.org/2000/svg', tag) : document.createElement(tag)
  for (const [key, value] of Object.entries(props)) {
    if (value === undefined || value === null || value === false) continue
    if (typeof value === 'function') node.addEventListener(key, value)
    else if (key === 'class') node.setAttribute('class', value)
    else if (key === 'text') node.textContent = value
    else if (key === 'style') for (const [name, v] of Object.entries(value)) node.style.setProperty(name, v)
    else if (key === 'value') node.value = value
    else node.setAttribute(key, value === true ? '' : value)
  }
  node.append(...children.flat().filter(x => x !== undefined && x !== null && x !== false))
  return node
}
el.svg = new Set(['path', 'circle', 'rect', 'line', 'polyline', 'g'])
const press = (text, click, kind = '', more = {}) => el('button', { type:'button', class:kind, click, ...more }, text)

const CMD = { GET:0xfe0002, SET:0xfe0003, LIST:0xfe0004, ADD:0xfe0005, REMOVE:0xfe0006, MOVE:0xfe0007, ITEM_GET:0xfe000d, ITEM_SET:0xfe000e,
  START:0xfe000f, POLL:0xfe0010, CANCEL:0xfe0011 }

const Api = (() => {
  const clock = { uptime:0, time:Math.floor(Date.now() / 1000), offset:0 }
  let queue = [], planned = false
  async function send(method, path, body, more = {}) {
    let res
    try {
      res = await fetch('/webfig/' + path, { method, credentials:'same-origin', cache:'no-store', ...more, body:body && JSON.stringify(body),
        headers:{ 'X-OpenROS-Request':'1', ...(body ? { 'Content-Type':'application/json' } : {}), ...more.headers } })
    } catch {
      throw Object.assign(new Error('The router does not answer'), { offline:true })
    }
    const data = await res.json().catch(() => ({}))
    if (!res.ok) throw Object.assign(new Error(data.error || 'The router refused the request'), { status:res.status })
    if (data.uptime !== undefined) Object.assign(clock, { uptime:data.uptime, time:data.time, offset:data.offset })
    return data
  }
  async function flush() {
    planned = false
    while (queue.length) {
      const part = queue.splice(0, 20)
      send('POST', 'objects', { calls:part.map(x => x.call) }).then(data => part.forEach((x, i) => {
        const reply = data.replies[i]
        reply.error === undefined ? x.done(reply) : x.fail(Object.assign(new Error(reply.error), reply))
      }), error => part.forEach(x => x.fail(error)))
    }
  }
  /** Calls of one moment share a request. */
  function ask(call) {
    return new Promise((done, fail) => {
      queue.push({ call, done, fail })
      if (!planned) { planned = true; setTimeout(flush, 0) }
    })
  }
  const call = async (path, cmd, data = {}) => (await ask({ path, cmd, data })).data
  // A command that answers without a start can take seconds. Others should not wait for it.
  const alone = async (path, cmd, data = {}) => {
    const reply = (await send('POST', 'objects', { calls:[{ path, cmd, data }] })).replies[0]
    if (reply.error !== undefined) throw Object.assign(new Error(reply.error), reply)
    return reply.data
  }
  const list = async (path, data = {}) => (await ask({ path, cmd:CMD.LIST, data })).rows
  /** A table together with what the router starts a new item with. */
  const fresh = path => ask({ path, cmd:CMD.LIST, data:{ ufe000c:0x20000000 } })
  const names = async path => (await ask({ path, names:true })).names
  return { send, call, alone, list, fresh, names, clock }
})()

/** Names of the tables that fields refer to. They load when first needed and refresh while in use. */
const Names = (() => {
  const cache = new Map(), waiting = new Set()
  const FRESH = 10000
  async function read(path, entry) {
    entry.busy = true
    try {
      const rows = await Api.names(path), text = JSON.stringify(rows)
      entry.at = Date.now()
      if (text !== entry.text) {
        entry.text = text
        entry.map = new Map(rows.map(([id, name, fields]) => [id, { name:choiceName(path, name, fields), fields }]))
        waiting.forEach(f => f(path))
      }
    } catch { entry.at = Date.now() } finally { entry.busy = false }
  }
  function get(path) {
    const key = path.join(',')
    let entry = cache.get(key)
    if (!entry) cache.set(key, entry = { map:new Map(), at:0 })
    if (!entry.busy && Date.now() - entry.at > FRESH) read(path, entry)
    return entry.map
  }
  return { get, stale:() => cache.forEach(x => { x.at = 0 }), watch:f => { waiting.add(f); return () => waiting.delete(f) },
    known:path => !!cache.get(path.join(','))?.at }
})()

/** The text of a choice: the field a table names its rows by, or the name in the console. */
function choiceName(path, name, fields) {
  const page = Model.pagesAt(path).find(x => typeof x.nameval === 'string'), n = page && Model.slot(page, page.nameval)
  return n && n.type === 'string' && fields[n.id] || name
}

/** What showing a value needs to know: names, the clock, and conditions on rows of other tables. */
const Context = {
  names:path => Names.get(path),
  get clock() { return Api.clock },
  get user() { return Model.system.user }, // The account of this page.
  holds:p => Model.holds(p),
  fits(p, row, path) {
    const page = Model.pagesAt(path)[0], known = []
    const names = x => { if (x && typeof x === 'object') { if (x.type === 'slot') known.push(x.slot); Object.values(x).forEach(names) } }
    names(p)
    // The router may know less about a table than a condition asks. Then offer every row.
    if (!page || known.some(name => !Model.slot(page, name))) return !known.length ? Model.holds(p) : true
    return Model.holds(p, undefined, name => Model.raw(Model.slot(page, name), row.fields, Context))
  },
  lookup(n, m) {
    const own = this.page && Model.slot(this.page, n.src), other = Model.pagesAt(n.path)[0]
    if (!own || !other) return undefined
    const wanted = Values.text(own, m, this), key = Model.slot(other, n.dst), value = Model.slot(other, n.val)
    if (!wanted || !key || !value) return undefined
    for (const row of Names.get(n.path).values()) if (Values.text(key, row.fields, this) === wanted) return Values.text(value, row.fields, this)
    return undefined
  },
  kind(m) { return this.page ? Model.kind(this.page, m) : '' },
  on(page, more = {}) { return Object.assign(Object.create(this), { page, modes:Context.modes }, more) },
  modes:{}
}

const store = {
  get(key, other) { try { return JSON.parse(localStorage.getItem('openros-' + key)) ?? other } catch { return other } },
  set(key, value) { try { localStorage.setItem('openros-' + key, JSON.stringify(value)) } catch { /* Settings then last for this page only. */ } }
}

// ---- messages and questions ----
const Notice = {
  show(text, bad = false, title = '') {
    const box = document.getElementById('notices')
    const item = el('div', { class:'notice' + (bad ? ' bad' : ''), role:bad ? 'alert' : 'status' }, el('span', {}, title ? el('b', { text:title }) : null, text),
      press('×', () => item.remove(), 'plain', { 'aria-label':'Close this message' }))
    box.append(item)
    while (box.children.length > 4) box.firstChild.remove()
    setTimeout(() => item.remove(), bad ? 12000 : 4000)
  },
  error(error) { this.show(error.message || String(error), true) }
}

function dialog(title, content, buttons) {
  return new Promise(done => {
    let answer
    const box = el('dialog', { class:'dialog', 'aria-label':title, close:() => { box.remove(); done(answer) } }, el('h2', { text:title }), content,
      el('div', { class:'actions' }, buttons.map(([text, value, kind]) => press(text, async () => {
        try { answer = typeof value === 'function' ? await value() : value } catch (error) { return Notice.error(error) }
        box.close()
      }, kind))))
    document.body.append(box)
    box.showModal()
    const first = box.querySelector('input,textarea,select') || box.querySelector('.actions button:last-child')
    if (first) first.focus()
  })
}
const confirmed = (text, action = 'OK', kind = 'primary') => dialog('Confirm', el('p', { text }), [['Cancel', false, kind === 'danger' ? 'second' : 'danger'], [action, true, kind]])
async function prompted(title, value, label = title) {
  const input = el('input', { type:'text', value, 'aria-label':label })
  input.addEventListener('keydown', e => { if (e.key === 'Enter') input.closest('dialog').querySelector('.actions button:last-child').click() })
  return dialog(title, input, [['Cancel', undefined, 'danger'], ['OK', () => input.value, 'primary']])
}

// Names the older map and graph views use.
const node = (tag, text = '', cls = '') => el(tag, { class:cls || undefined, text })
const button = (text, click, cls = '') => press(text, click, cls)
const yes = value => value === true || value === 'true' || value === 'yes'
const current = { path:'' }
async function request(path) {
  const res = await fetch(path, { credentials:'same-origin', cache:'no-store' })
  if (!res.ok) throw new Error('The router could not provide this data')
  return res.json()
}
