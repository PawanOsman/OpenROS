// Copyright (c) 2026 OpenROS contributors
// SPDX-License-Identifier: MIT
// https://github.com/PawanOsman/OpenROS
// A terminal for the router's console: a grid of cells, the escape sequences the console sends, and the keyboard.
'use strict'

class Screen {
  constructor(width, height) {
    Object.assign(this, { width, height, x:0, y:0, style:'', lines:[], history:[], top:0, bottom:height - 1, cursor:true, saved:[0, 0] })
    this.lines = Array.from({ length:height }, () => this.blank())
    this.decoder = new TextDecoder()
    this.pending = ''
  }
  blank() { return Array.from({ length:this.width }, () => [' ', '']) }
  resize(width, height) {
    const fit = line => line.length < width ? [...line, ...Array.from({ length:width - line.length }, () => [' ', ''])] : line.slice(0, width)
    this.width = width
    this.lines = this.lines.map(fit)
    while (this.lines.length > height) { if (this.y > 0) { this.history.push(this.lines.shift()); this.y-- } else this.lines.pop() }
    this.height = height
    while (this.lines.length < height) this.lines.push(this.blank())
    this.x = Math.min(this.x, width - 1)
    this.top = 0
    this.bottom = height - 1
  }
  write(bytes) {
    let s = this.pending + this.decoder.decode(bytes, { stream:true }), i = 0
    this.pending = ''
    while (i < s.length) {
      const c = s[i]
      if (c === '\x1b') {
        const m = /^\x1b(?:\[([?>=]?)([\d;]*)([ -/]*[@-~])|\]([^\x07\x1b]*)(?:\x07|\x1b\\)|([()][0-9A-Za-z])|([^[\]()]))/.exec(s.slice(i, i + 400))
        if (!m) {
          if (s.length - i < 400) { this.pending = s.slice(i); break } // The rest of the sequence comes with the next block.
          i++
          continue
        }
        if (m[3]) this.control(m[1], m[2], m[3])
        else if (m[6]) this.single(m[6])
        i += m[0].length
      } else {
        const code = s.codePointAt(i), text = String.fromCodePoint(code)
        i += text.length
        if (c === '\r') this.x = 0
        else if (c === '\n') this.down()
        else if (c === '\b') this.x = Math.max(0, this.x - 1)
        else if (c === '\t') this.x = Math.min(this.width - 1, (this.x >> 3 << 3) + 8)
        else if (code >= 32 && code !== 127) this.put(text)
      }
    }
  }
  put(text) {
    if (this.x >= this.width) { this.x = 0; this.down() }
    this.lines[this.y][this.x++] = [text, this.style]
  }
  down() {
    if (this.y !== this.bottom) { this.y = Math.min(this.height - 1, this.y + 1); return }
    const [old] = this.lines.splice(this.top, 1)
    this.lines.splice(this.bottom, 0, this.blank())
    if (!this.top && !this.other) this.history.push(old)
    if (this.history.length > 2000) this.history.splice(0, 200)
  }
  single(c) {
    if (c === '7') this.saved = [this.x, this.y]
    if (c === '8') [this.x, this.y] = this.saved
    if (c === 'M') {
      if (this.y === this.top) { this.lines.splice(this.bottom, 1); this.lines.splice(this.top, 0, this.blank()) } else this.y = Math.max(0, this.y - 1)
    }
    if (c === 'c') { this.lines = Array.from({ length:this.height }, () => this.blank()); this.x = this.y = 0; this.style = '' }
  }
  control(mark, args, end) {
    const list = args.split(';').map(Number), n = Math.max(1, list[0] || 0), to = (v, max) => Math.max(0, Math.min(max, v))
    if (mark === '?') {
      const on = end === 'h'
      if (!'hl'.includes(end)) return
      if (list.includes(25)) this.cursor = on
      if (list.includes(1)) this.application = on
      if (list.includes(1049) || list.includes(47)) {
        if (on && !this.other) { this.other = [this.lines, this.x, this.y]; this.lines = Array.from({ length:this.height }, () => this.blank()); this.x = this.y = 0 }
        else if (!on && this.other) {
          [this.lines, this.x, this.y] = this.other
          this.other = null
          this.resize(this.width, this.height)
        }
      }
      return
    }
    const line = this.lines[this.y], clear = (row, from, till) => { for (let k = from; k < till; k++) row[k] = [' ', ''] }
    switch (end) {
      case 'A': this.y = to(this.y - n, this.height - 1); break
      case 'B': this.y = to(this.y + n, this.height - 1); break
      case 'C': this.x = to(this.x + n, this.width - 1); break
      case 'D': this.x = to(Math.min(this.x, this.width - 1) - n, this.width - 1); break
      case 'E': this.y = to(this.y + n, this.height - 1); this.x = 0; break
      case 'G': this.x = to(n - 1, this.width - 1); break
      case 'd': this.y = to(n - 1, this.height - 1); break
      case 'H': case 'f': this.y = to(n - 1, this.height - 1); this.x = to((list[1] || 1) - 1, this.width - 1); break
      case 'J':
        if (!list[0]) { clear(line, this.x, this.width); this.lines.slice(this.y + 1).forEach(row => clear(row, 0, this.width)) }
        else if (list[0] === 1) { this.lines.slice(0, this.y).forEach(row => clear(row, 0, this.width)); clear(line, 0, this.x + 1) }
        else { this.lines.forEach(row => clear(row, 0, this.width)); if (list[0] === 3) this.history = [] }
        break
      case 'K': list[0] === 1 ? clear(line, 0, this.x + 1) : clear(line, list[0] === 2 ? 0 : this.x, this.width); break
      case 'P': line.splice(this.x, n); while (line.length < this.width) line.push([' ', '']); break
      case '@': line.splice(this.x, 0, ...Array.from({ length:Math.min(n, this.width) }, () => [' ', ''])); line.length = this.width; break
      case 'X': clear(line, this.x, Math.min(this.width, this.x + n)); break
      case 'L': case 'M': {
        for (let k = 0; k < Math.min(n, this.height); k++) {
          this.lines.splice(end === 'L' ? this.bottom : this.y, 1)
          this.lines.splice(end === 'L' ? this.y : this.bottom, 0, this.blank())
        }
        break
      }
      case 'r': this.top = to((list[0] || 1) - 1, this.height - 1); this.bottom = to((list[1] || this.height) - 1, this.height - 1); this.x = this.y = 0; break
      case 's': this.saved = [this.x, this.y]; break
      case 'u': [this.x, this.y] = this.saved; break
      case 'n': if (list[0] === 6 && this.answer) this.answer('\x1b[' + (this.y + 1) + ';' + (this.x + 1) + 'R'); break
      case 'm': this.paint(args === '' ? [0] : list); break
      default:
    }
  }
  paint(list) {
    const set = new Set(this.style.split(' ').filter(Boolean))
    const color = (kind, name) => { for (const x of set) if (x[0] === kind && /^[fb]\d/.test(x)) set.delete(x); if (name !== '') set.add(kind + name) }
    for (let i = 0; i < list.length; i++) {
      const v = list[i]
      if (!v) set.clear()
      else if (v === 1) set.add('bold')
      else if (v === 2) set.add('dim')
      else if (v === 4) set.add('under')
      else if (v === 7) set.add('swap')
      else if (v === 22) { set.delete('bold'); set.delete('dim') } else if (v === 24) set.delete('under')
      else if (v === 27) set.delete('swap')
      else if (v >= 30 && v < 38) color('f', v - 30)
      else if (v >= 40 && v < 48) color('b', v - 40)
      else if (v >= 90 && v < 98) color('f', v - 82)
      else if (v === 39) color('f', '')
      else if (v === 49) color('b', '')
      else if (v === 38 || v === 48) {
        if (list[i + 1] === 5 && list[i + 2] < 16) color(v === 38 ? 'f' : 'b', list[i + 2] % 8)
        i += list[i + 1] === 5 ? 2 : list[i + 1] === 2 ? 4 : 0
      }
    }
    this.style = [...set].join(' ')
  }
}

class TerminalView extends View {
  constructor(page) {
    super(page)
    this.out = el('pre', { class:'screen', 'aria-hidden':'true' })
    this.input = el('textarea', { class:'typing', 'aria-label':'Terminal input', autocapitalize:'off', autocomplete:'off', autocorrect:'off', spellcheck:'false', rows:1 })
    this.box = el('div', { class:'terminal' }, this.out, this.input)
    const preset = App.take(), fields = (page.c || []).filter(x => x.type !== 'contextmenu')
    // Kind 0 is a terminal of this router. The others ask for an address first.
    this.form = fields.length ? new Form({ ...page, c:fields }, fields, { isNew:true, marks:false, message:preset.values || {} }) : null
    if (this.form && this.read('Type') !== '') this.el.append(el('div', { class:'inner ask' }, this.form.el,
      press('Connect', () => this.open().catch(error => Notice.error(error)), 'primary')))
    else this.form = null
    const keys = [['Tab', '\t'], ['Esc', '\x1b'], ['Ctrl+C', '\x03'], ['Ctrl+X', '\x18'], ['↑', '\x1b[A'], ['↓', '\x1b[B'], ['←', '\x1b[D'], ['→', '\x1b[C']]
    this.keys = el('div', { class:'toolbar keys' }, keys.map(([text, code]) => press(text, () => { this.type(code); this.input.focus() }, 'soft key')), this.form ? null : press('New session', () => this.open(), 'soft'),
      el('span', { class:'hint', text:'Press Shift + Tab to leave the terminal' }))
    this.el.append(this.box, this.keys)
    this.box.addEventListener('mouseup', () => { if (!String(getSelection())) this.input.focus({ preventScroll:true }) })
    this.input.addEventListener('keydown', e => this.key(e))
    this.input.addEventListener('input', () => { if (this.input.value && !this.composing) { this.type(this.input.value.replace(/\n/g, '\r')); this.input.value = '' } })
    this.input.addEventListener('compositionstart', () => { this.composing = true })
    this.input.addEventListener('compositionend', () => { this.composing = false; this.type(this.input.value); this.input.value = '' })
    this.input.addEventListener('paste', e => { e.preventDefault(); this.type(e.clipboardData.getData('text').replace(/\r?\n/g, '\r')) })
    this.watcher = new ResizeObserver(() => { clearTimeout(this.fitting); this.fitting = setTimeout(() => this.fit(), 150) })
    this.queue = ''
    queueMicrotask(() => { if (!this.form) this.open(); this.watcher.observe(this.box) })
  }
  read(name) {
    const n = Model.slot(this.page, name)
    return n ? Values.text(n, this.form.m, this.context) : ''
  }
  /** Where the session goes, from the fields that are on screen. */
  target() {
    if (!this.form) return {}
    const m = this.form.collect(), open = new Set(this.form.open().map(x => x.n)), out = { kind:m[Model.slot(this.page, 'Type').id] || 0 }
    for (const [n] of [...open].map(x => [x])) {
      if (/address$/i.test(n.name) && !/^src/i.test(n.name)) out.host = Values.text(n, m, this.context)
      if (/user/i.test(n.name)) out.user = Values.text(n, m, this.context)
      if (n.name === 'VRF' && m[n.id] !== undefined) out.vrf = m[n.id]
    }
    return out
  }
  size() {
    const probe = el('span', { text:'M'.repeat(50), class:'probe' })
    this.out.append(probe)
    const box = probe.getBoundingClientRect(), style = getComputedStyle(this.box)
    probe.remove()
    const room = this.box.clientWidth - parseFloat(style.paddingLeft) - parseFloat(style.paddingRight)
    return [Math.max(40, Math.min(250, Math.floor(room / (box.width / 50 || 8)))), Math.max(10, Math.min(100, Math.floor((this.box.clientHeight - 16) / (box.height || 17))))]
  }
  tell(body) { return Api.send('POST', 'terminal', body) }
  async open() {
    const target = this.target()
    await this.shut()
    const [width, height] = this.size()
    this.screen = new Screen(width, height)
    this.screen.answer = s => this.type(s)
    try {
      const reply = await this.tell({ do:'open', width, height, ...target })
      this.id = reply.id
      this.show(reply)
      this.input.focus({ preventScroll:true })
      this.listen()
    } catch (error) { this.trouble(error) }
  }
  show(reply) {
    if (reply.data) {
      this.screen.write(Uint8Array.from(atob(reply.data), x => x.charCodeAt(0)))
      this.draw()
    }
    if (reply.closed && this.id !== undefined) {
      this.id = undefined
      this.screen.write(new TextEncoder().encode('\r\n[Session closed]\r\n'))
      this.draw()
    }
    return !!reply.data
  }
  /** Ask often while output arrives or the user types, and slowly otherwise. */
  async listen() {
    clearTimeout(this.timer)
    const id = this.id
    if (this.stopped || id === undefined) return
    try {
      if (!document.hidden && !this.sending) this.quiet = this.show(await this.tell({ do:'read', id })) ? 0 : (this.quiet || 0) + 1
    } catch (error) {
      if (error.status !== 401) this.trouble(error)
      this.quiet = 20
    }
    if (this.id === id) this.timer = setTimeout(() => this.listen(), this.quiet < 4 ? 80 : this.quiet < 20 ? 300 : 1000)
  }
  type(text) {
    this.queue += text
    this.quiet = 0
    if (!this.sending) this.flush()
  }
  async flush() {
    this.sending = true
    while (this.queue && this.id !== undefined) {
      const data = this.queue.slice(0, 1000), id = this.id
      this.queue = this.queue.slice(1000)
      // A command can print for a long time before the write returns.
      const early = setTimeout(async function read(self) {
        if (!self.sending || self.id !== id) return
        self.show(await self.tell({ do:'read', id }).catch(() => ({})))
        setTimeout(read, 250, self)
      }, 250, this)
      try { this.show(await this.tell({ do:'write', id, data })); this.trouble(null) } catch (error) { this.trouble(error) } finally { clearTimeout(early) }
    }
    this.queue = ''
    this.sending = false
    this.listen()
  }
  key(e) {
    const codes = { Enter:'\r', Backspace:'\x7f', Tab:'\t', Escape:'\x1b', ArrowUp:'\x1b[A', ArrowDown:'\x1b[B', ArrowRight:'\x1b[C', ArrowLeft:'\x1b[D', Home:'\x1b[H', End:'\x1b[F',
      Delete:'\x1b[3~', Insert:'\x1b[2~', PageUp:'\x1b[5~', PageDown:'\x1b[6~', F1:'\x1bOP', F2:'\x1bOQ', F3:'\x1bOR', F4:'\x1bOS' }
    if (e.isComposing) return
    if ((e.ctrlKey || e.metaKey) && (e.shiftKey || e.metaKey) && 'cv'.includes(e.key.toLowerCase())) return
    if (e.ctrlKey && e.key.toLowerCase() === 'c' && String(getSelection())) return
    if (e.ctrlKey && e.key.toLowerCase() === 'v') return
    // Shift and Tab still leave the terminal, for people who use only a keyboard.
    if (e.key === 'Tab' && e.shiftKey) return
    let code
    if (e.ctrlKey && !e.altKey && /^[a-z[\]\\]$/i.test(e.key)) code = String.fromCharCode(e.key.toUpperCase().charCodeAt(0) - 64)
    else if (codes[e.key]) code = codes[e.key]
    if (!code) return
    e.preventDefault()
    this.type(code)
  }
  draw() {
    const { screen } = this, rows = []
    const line = (cells, cursor) => {
      const parts = []
      let text = '', style = null
      const flush = () => { if (text) parts.push(style ? el('span', { class:style, text }) : text); text = '' }
      let end = cells.length
      while (end > 0 && cells[end - 1][0] === ' ' && !cells[end - 1][1] && end - 1 > cursor) end--
      for (let i = 0; i < end; i++) {
        const own = cells[i][1] + (i === cursor ? ' cursor' : '')
        if (own !== style) { flush(); style = own }
        text += cells[i][0]
      }
      flush()
      return parts
    }
    const all = screen.other ? screen.lines : [...screen.history.slice(-500), ...screen.lines], first = all.length - screen.lines.length
    all.forEach((cells, i) => rows.push(...line(cells, screen.cursor && i - first === screen.y ? Math.min(screen.x, screen.width - 1) : -1), '\n'))
    rows.pop()
    const bottom = this.box.scrollHeight - this.box.scrollTop - this.box.clientHeight < 40
    this.out.replaceChildren(...rows)
    if (bottom || this.sending) this.box.scrollTop = this.box.scrollHeight
  }
  fit() {
    if (this.stopped || !this.screen || !this.box.clientWidth) return
    const [width, height] = this.size()
    if (width === this.screen.width && height === this.screen.height) return
    this.screen.resize(width, height)
    this.draw()
    if (this.id !== undefined) this.tell({ do:'resize', id:this.id, width, height }).then(x => this.show(x), () => {})
  }
  async shut() {
    clearTimeout(this.timer)
    const id = this.id
    this.id = undefined
    if (id !== undefined) await Api.send('POST', 'terminal', { do:'close', id }, { keepalive:true }).catch(() => {})
  }
  stop() { this.watcher.disconnect(); super.stop(); this.shut() }
}
