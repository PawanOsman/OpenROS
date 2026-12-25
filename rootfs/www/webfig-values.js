// Copyright (c) 2026 OpenROS contributors
// SPDX-License-Identifier: MIT
// https://github.com/PawanOsman/OpenROS
// The value types of the window descriptions: how a field sits in a message, how it reads as text and back.
// A message is an object such as {u1: 5, b2: true}: a letter for the wire type and the field's hexadecimal number.
'use strict'

const NONE = 0xffffffff, ID = 'ufe0001', CLEARED = 'Uff0014'
const WIRE = { b:0, u:0x08, q:0x10, a:0x18, s:0x20, m:0x28, r:0x30, B:0x80, U:0x88, Q:0x90, A:0x98, S:0xa0, M:0xa8, R:0xb0 }
// Parts of the layout that stand for a fixed field of every table.
const MARKS = { enable:'bfe000a', comment:'sfe0009', dynamic:'bfe0007', invalid:'bfe0008' }
/** What the router itself says about a row: a list of texts. */
const REMARKS = 'Sfe001c'
const SCOPE = [20, 0], VRFS = [20, 101]
const ADDRESS = { family:'ufeff1f', ip4:'ufeff20', ip6:'afeff21', link:'ufeff22', vrf:'ufeff23', prefix:'ufeff25', host:'sfeff26', text:'sfeff2b', mac:'rfeff2f' }

const Values = (() => {
  const fail = text => { throw new Error(text) }
  const kids = n => Array.isArray(n.c) ? n.c : []
  const clone = (n, more) => Object.assign({}, n, more)
  const number = v => typeof v === 'string' ? Number(v) : v
  const uint = v => v < 0 ? v + 0x100000000 : v

  // ---- addresses ----
  const ip4 = v => [v & 255, v >>> 8 & 255, v >>> 16 & 255, v >>> 24].join('.')
  const order = v => ((v & 255) * 0x1000000 + (v >>> 8 & 255) * 0x10000 + (v >>> 16 & 255) * 256 + (v >>> 24)) >>> 0
  function ip4Value(text) {
    const m = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(text.trim())
    if (!m || m.slice(1).some(x => x > 255)) fail('Enter an IPv4 address such as 192.0.2.1')
    return (+m[1] + +m[2] * 256 + +m[3] * 65536 + +m[4] * 16777216) >>> 0
  }
  const maskOf = bits => bits ? order(0xffffffff << 32 - bits >>> 0) : 0
  function bitsOf(mask) {
    const v = order(mask)
    let n = 0
    while (n < 32 && v >>> 31 - n & 1) n++
    return maskOf(n) === mask >>> 0 ? n : -1
  }
  function ip6(hex) {
    const words = hex.match(/.{4}/g).map(w => parseInt(w, 16))
    if (words.slice(0, 5).every(w => !w) && words[5] === 0xffff)
      return '::ffff:' + [words[6] >> 8, words[6] & 255, words[7] >> 8, words[7] & 255].join('.')
    let best = [0, 0]
    for (let i = 0; i < 8; i++) {
      let j = i
      while (j < 8 && !words[j]) j++
      if (j - i > best[1] && j - i > 1) best = [i, j - i]
    }
    const text = list => list.map(w => w.toString(16)).join(':')
    return best[1] ? text(words.slice(0, best[0])) + '::' + text(words.slice(best[0] + best[1])) : text(words)
  }
  function ip6Value(text) {
    let s = text.trim().toLowerCase()
    const wrong = () => fail('Enter an IPv6 address such as 2001:db8::1')
    const tail = /^(.*:)(\d+\.\d+\.\d+\.\d+)$/.exec(s)
    if (tail) {
      const v = order(ip4Value(tail[2]))
      s = tail[1] + (v >>> 16).toString(16) + ':' + (v & 0xffff).toString(16)
    }
    const halves = s.split('::')
    if (!s.includes(':') || halves.length > 2) wrong()
    const list = halves.map(h => h ? h.split(':') : [])
    if (list.flat().some(w => !/^[0-9a-f]{1,4}$/.test(w))) wrong()
    const missing = 8 - list.flat().length
    if (halves.length === 2 ? missing < 1 : missing) wrong()
    if (halves.length === 2) list[0].push(...Array(missing).fill('0'))
    return list.flat().map(w => w.padStart(4, '0')).join('')
  }
  const mac = hex => (hex.match(/../g) || []).join(':').toUpperCase()
  function macValue(text) {
    const hex = text.trim().replace(/[:.-]/g, '').toLowerCase()
    return /^[0-9a-f]{12}$/.test(hex) ? hex : fail('Enter a MAC address such as 02:00:00:00:00:01')
  }
  const isMac = text => /^[0-9a-f]{2}([:-][0-9a-f]{2}){5}$/i.test(text)

  // ---- numbers, sizes and times ----
  function grouped(v) {
    const s = typeof v === 'string' ? v : String(Math.trunc(v))
    return s.replace(/\B(?=(\d{3})+(?!\d))/g, ' ')
  }
  function sized(v, step, names) {
    let i = 0
    v = number(v)
    while (v >= step && i < names.length - 1) { v /= step; i++ }
    return (i && v < 100 ? Math.floor(v * 10) / 10 : Math.floor(v)) + ' ' + names[i]
  }
  const bytes = v => sized(v, 1024, ['B', 'KiB', 'MiB', 'GiB', 'TiB', 'PiB'])
  const rate = v => sized(v, 1000, ['bps', 'kbps', 'Mbps', 'Gbps', 'Tbps'])
  function short(v) {
    for (const [size, name] of [[1e9, 'G'], [1e6, 'M'], [1e3, 'k']]) if (v && number(v) % size === 0) return number(v) / size + name
    return String(v)
  }
  const SCALE = { k:1e3, m:1e6, g:1e9, t:1e12, ki:1024, mi:1048576, gi:1073741824, ti:1099511627776 }
  function count(text, n = {}) {
    const s = text.trim().toLowerCase().replace(/ (?=\d{3}\b)/g, '')
    if (n.radix === 16 || s.startsWith('0x')) {
      const hex = s.replace(/^0x/, '')
      return /^[0-9a-f]{1,13}$/.test(hex) ? parseInt(hex, 16) : fail('Enter a hexadecimal number')
    }
    const m = /^(-?\d+(?:\.\d+)?)\s*(?:([kmgt]i?)?(?:b|bps)?)$/.exec(s)
    if (!m) fail('Enter a number')
    if (/^\d{16,20}$/.test(s)) return s
    const v = m[1] * (SCALE[m[2]] || 1)
    return Number.isInteger(v) || m[2] ? Math.round(v) : fail('Enter a whole number')
  }
  function clock(v) {
    const whole = Math.floor(v), days = Math.floor(whole / 86400), part = Math.round((v - whole) * 1000)
    const two = x => String(x).padStart(2, '0')
    return (days ? days + 'd ' : '') + [whole / 3600 % 24, whole / 60 % 60, whole % 60].map(x => two(Math.floor(x))).join(':') +
      (part ? '.' + String(part).padStart(3, '0') : '')
  }
  const UNITS = { w:604800, d:86400, h:3600, m:60, s:1, ms:.001, us:.000001 }
  function seconds(text) {
    let s = text.trim().toLowerCase(), total = 0
    if (/^\d+(\.\d+)?$/.test(s)) return +s
    const at = /(\d+):(\d\d)(?::(\d\d)(\.\d+)?)?$/.exec(s)
    if (at) {
      total = at[1] * 3600 + at[2] * 60 + +(at[3] || 0) + +(at[4] || 0)
      s = s.slice(0, at.index)
    }
    if (!s && !at || s.replace(/\d+(\.\d+)?\s*(ms|us|[wdhms])/g, '').trim()) fail('Enter a time such as 00:10:00 or 5m30s')
    for (const [, n, unit] of s.matchAll(/(\d+(?:\.\d+)?)\s*(ms|us|[wdhms])/g)) total += n * UNITS[unit]
    return total
  }
  const day = v => new Date(v * 1000).toISOString().slice(0, 10)
  const moment = v => new Date(v * 1000).toISOString().slice(0, 19).replace('T', ' ')
  function momentValue(text) {
    const m = /^(\d{4})-(\d\d)-(\d\d)(?:[ T](\d\d):(\d\d)(?::(\d\d))?)?$/.exec(text.trim())
    const v = m && Date.UTC(m[1], m[2] - 1, m[3], m[4] || 0, m[5] || 0, m[6] || 0)
    return m && day(v / 1000) === text.trim().slice(0, 10) ? v / 1000 : fail('Enter a date such as 2027-01-31')
  }

  // ---- lists of choices ----
  const table = map => Array.isArray(map) ? map.map((label, i) => [i, label]) : Object.entries(map).map(([k, label]) => [+k, label])
  /** The label of a number, or undefined. */
  function label(v, n, c, m) {
    if (!v) return undefined
    if (v.type === 'static') return Array.isArray(v.map) ? v.map[n] : v.map[n]
    if (v.type === 'dynamic') return c.names(v.path).get(n)?.name
    if (v.type === 'pair') return v.c.map(x => label(x, n, c, m)).find(x => x !== undefined)
    if (v.type === 'defenum') return n === v.defid ? v.defname : label(v.values, n, c, m)
    if (v.type === 'offsetenum') return label(v.values, n, c, m)
    return v.values && typeof v.values === 'object' ? label(v.values, n, c, m) : undefined
  }
  /** Every choice as [number, label], after the conditions in the description. */
  function choices(v, c, m) {
    if (!v) return []
    if (v.type === 'static') return table(v.map)
    if (v.type === 'dynamic') return [...c.names(v.path)].filter(([, row]) => row.name !== undefined && row.name !== null &&
      (!v.pred || c.fits(v.pred, row, v.path))).map(([id, row]) => [id, row.name])
    if (v.type === 'pair') return v.c.flatMap(x => choices(x, c, m))
    if (v.type === 'defenum') return [[v.defid, v.defname], ...choices(v.values, c, m).filter(([id]) => id !== v.defid)]
    if (v.type === 'enumfilter') {
      const rules = new Map(v.filters.map(f => [f.id, f.pred]))
      return choices(v.values, c, m).filter(([id]) => rules.has(id) && (!rules.get(id) || c.holds(rules.get(id))))
    }
    return v.values && typeof v.values === 'object' ? choices(v.values, c, m) : []
  }
  /** Tables whose names a field shows. */
  function sources(n, found = []) {
    const look = v => {
      if (!v || typeof v !== 'object') return
      if (v.type === 'dynamic') found.push(v.path)
      if (Array.isArray(v.c)) v.c.forEach(look)
      look(v.values)
    }
    look(n.values)
    if (n.type === 'hyperlink' || n.type === 'lookup') found.push(n.path)
    if (['addr', 'multi', 'multiaddr'].includes(n.type)) found.push(SCOPE)
    if (n.type === 'addr') found.push(VRFS)
    kids(n).forEach(x => sources(x, found))
    return found
  }
  function pick(n, text, c, m) {
    const s = text.trim().toLowerCase()
    const hit = choices(n.values, c, m).find(([, name]) => String(name).toLowerCase() === s)
    return hit ? hit[0] : undefined
  }

  // ---- one type each: get and put a message's value, show it, parse it ----
  const plain = { get:(n, m) => m[n.id], put:(n, v, m) => { m[n.id] = v } }
  const typed = (show, parse, more) => Object.assign({ show, parse }, plain, more)
  const signed = (n, v) => {
    if (typeof v === 'string') return n.id && n.id[0] === 'q' ? BigInt.asIntN(64, BigInt(v)).toString() : v
    return v > 0x7fffffff && (!n.id || n.id[0] === 'u') ? v - 0x100000000 : v
  }
  const scaled = by => typed((n, v) => {
    const scale = n.scale || by, digits = String(scale).length - 1
    const s = (number(signed(n, v)) / scale + (n.offset ? -n.offset : 0)).toFixed(digits)
    return n.trimzeros ? s.replace(/\.?0+$/, '') : s
  }, (n, s) => {
    const v = /^-?\d+(\.\d+)?$/.test(s.trim()) ? Math.round((+s + (n.offset || 0)) * (n.scale || by)) : fail('Enter a number')
    return n.id && n.id[0] === 'q' ? v : uint(v)
  })
  // Counters are written in groups of three digits.
  const counter = typed((n, v) => String(number(signed(n, v))).replace(/\B(?=(\d{3})+$)/g, ' '), (n, s) => count(s.replace(/ /g, ''), n))
  const words = typed((n, v) => v, (n, s) => s)
  const whole = typed((n, v) => n.radix === 16 ? '0x' + v.toString(16) : String(typeof v === 'boolean' ? +v : v), (n, s) => {
    const v = count(s, n)
    return n.id && n.id[0] === 'b' ? !!v : v
  })
  const pairOf = (n, low, high, c) => low === high ? show(n, low, c) : show(n, low, c) + '-' + show(n, high, c)
  const range = {
    get:(n, m) => m[n.id] === undefined ? undefined : [m[n.id], m[n.highid || n.idhigh] ?? m[n.id]],
    put:(n, v, m) => { m[n.id] = v[0]; m[n.highid || n.idhigh] = v[1] },
    show:(n, v, c) => pairOf(clone(n, { type:n.type === 'integerrange' ? 'integer' : 'number', id:'u0' }), v[0], v[1], c),
    parse:(n, s) => {
      const m = /^(-?[\w.]+)(?:\s*(?:-|\.\.)\s*(-?[\w.]+))?$/.exec(s.trim()) || fail('Enter a number or a range such as 10-20')
      const low = uint(count(m[1], n)), high = m[2] === undefined ? low : uint(count(m[2], n))
      return n.type === 'numberrange' && high < low ? fail('The end of the range is before its start') : [low, high]
    }
  }

  function network(n, s) {
    const m = /^([\d.]+)(?:\/([\d.]+)|\s*-\s*([\d.]+))?$/.exec(s.trim()) || fail('Enter an address or a network such as 192.0.2.0/24')
    const ip = ip4Value(m[1])
    let mask = n.defmask ?? NONE
    if (m[2]) {
      if (m[2].includes('.')) mask = ip4Value(m[2])
      else mask = m[2] <= 32 ? maskOf(+m[2]) : fail('The prefix length is 0 to 32')
    }
    if (!n.range) return m[3] ? fail('Enter one network, not a range') : [ip, mask]
    if (m[3]) return order(ip4Value(m[3])) < order(ip) ? fail('The end of the range is before its start') : [ip, ip4Value(m[3])]
    return [(ip & mask) >>> 0, (ip & mask | ~mask) >>> 0]
  }
  function networkText(n, [ip, mask]) {
    if (mask === undefined) return ip4(ip)
    if (!n.range) {
      const bits = bitsOf(mask)
      return bits === 32 && n.defmask === undefined && !n.showmask ? ip4(ip) : ip4(ip) + '/' + (bits < 0 ? ip4(mask) : bits)
    }
    const size = order(mask) - order(ip) + 1, bits = 32 - Math.log2(size)
    if (size === 1) return ip4(ip)
    return Number.isInteger(bits) && order(ip) % size === 0 ? ip4(ip) + '/' + bits : ip4(ip) + '-' + ip4(mask)
  }

  function addressText(n, v, c) {
    let s = v[ADDRESS.ip4] !== undefined ? ip4(v[ADDRESS.ip4]) : v[ADDRESS.ip6] !== undefined ? ip6(v[ADDRESS.ip6])
      : v[ADDRESS.host] ?? v[ADDRESS.text] ?? (v[ADDRESS.mac] ? mac(v[ADDRESS.mac]) : '')
    if (v[ADDRESS.prefix] !== undefined && s) s += '/' + v[ADDRESS.prefix]
    const link = v[ADDRESS.link], vrf = v[ADDRESS.vrf]
    if (link !== undefined && link !== NONE) {
      const name = c.names(SCOPE).get(link)?.name ?? String(link)
      s = s ? s + '%' + name : name
    }
    if (vrf !== undefined && vrf !== NONE && s) {
      const name = c.names(VRFS).get(vrf)?.name
      if (name && name !== 'main') s += '@' + name
    }
    return s
  }
  function addressValue(n, text, c) {
    const v = {}
    let s = text.trim()
    const named = (path, name, what) => {
      for (const [id, row] of c.names(path)) if (row.name === name) return id
      return fail(what + ' ' + name + ' does not exist')
    }
    const [front, vrf] = s.split('@')
    if (vrf !== undefined) v[ADDRESS.vrf] = named(VRFS, vrf, 'The VRF')
    const [body, link] = front.split('%')
    const [host, prefix] = body.split('/')
    if (/^[\d.]+$/.test(host) && host.includes('.')) Object.assign(v, { [ADDRESS.family]:1, [ADDRESS.ip4]:ip4Value(host) })
    else if (isMac(host)) v[ADDRESS.mac] = macValue(host)
    else if (host.includes(':')) Object.assign(v, { [ADDRESS.family]:2, [ADDRESS.ip6]:ip6Value(host) })
    else {
      const id = [...c.names(SCOPE)].find(([, row]) => row.name === host)
      if (id) Object.assign(v, { [ADDRESS.family]:9, [ADDRESS.link]:id[0] })
      else if (/^[\w.-]+$/.test(host)) v[ADDRESS.host] = host
      else fail('Enter an address, a host name or an interface')
    }
    if (prefix !== undefined) {
      const most = v[ADDRESS.ip6] ? 128 : 32
      v[ADDRESS.prefix] = /^\d+$/.test(prefix) && prefix <= most ? +prefix : fail('The prefix length is 0 to ' + most)
    }
    if (link !== undefined) v[ADDRESS.link] = named(SCOPE, link, 'The interface')
    return v
  }

  // A bit mask or a list of numbers, kept as a list.
  const several = {
    get:(n, m) => {
      const v = m[n.id]
      if (v === undefined || Array.isArray(v)) return v
      return Array.from({ length:n.id[0] === 'q' ? 53 : 32 }, (_, i) => i).filter(i => Math.floor(number(v) / 2 ** i) % 2)
    },
    put:(n, v, m) => { m[n.id] = n.id[0] === 'U' ? v : v.reduce((sum, i) => sum + 2 ** i, 0) },
    show:(n, v, c, m) => v.map(i => label(n.values, i, c, m) ?? (n.id[0] === 'U' ? String(i) : undefined)).filter(x => x !== undefined).join(', '),
    parse:(n, s, c, m) => s.split(',').map(x => x.trim()).filter(Boolean).map(x => pick(n, x, c, m) ?? fail(x + ' is not a choice here'))
  }

  const first = n => kids(n)[0] || { type:'string' }
  const bitlist = n => clone(first(n), { id:n.id, type:'set' })
  const types = {
    number:whole, bignumber:typed((n, v) => grouped(v), (n, s) => count(s, n)),
    integer:typed((n, v) => String(signed(n, v)), (n, s) => {
      const v = count(s, n)
      return n.id && n.id[0] === 'q' ? v : uint(v)
    }),
    fixedpoint:scaled(1), decimal:counter, bigdecimal:counter,
    unit:typed((n, v) => short(v), (n, s) => count(s, n)), bigunit:typed((n, v) => short(v), (n, s) => count(s, n)),
    bytes:typed((n, v) => bytes(v), (n, s) => count(s, n)), kbytes:typed((n, v) => bytes(number(v) * 1024), (n, s) => Math.round(count(s, n) / 1024)),
    bigbytes:typed((n, v) => n.precise ? grouped(v) : bytes(v), (n, s) => count(s, n)),
    bitrate:typed((n, v) => rate(v), (n, s) => count(s, n)), bigbitrate:typed((n, v) => rate(v), (n, s) => count(s, n)),
    changerate:typed((n, v) => grouped(Math.round(v)) + '/s'), bigchangerate:typed((n, v) => grouped(Math.round(v)) + '/s'),
    bigbitchangerate:typed((n, v) => rate(v * 8)),
    as:typed((n, v) => String(v), (n, s) => {
      const m = /^(\d+)\.(\d+)$/.exec(s.trim())
      return m ? m[1] * 65536 + +m[2] : count(s, n)
    }),
    numbar:scaled(1), string:words, multilinestring:words, script:words, version:words, packet:words, community:words, secret:words, password:words,
    bool:typed((n, v) => v ? 'yes' : 'no', (n, s) => /^(yes|true|1|on)$/i.test(s), {
      get:(n, m) => m[n.id] === undefined ? undefined : !!m[n.id] !== !!n.inv, put:(n, v, m) => { m[n.id] = !!v !== !!n.inv }
    }),
    flag:typed((n, v) => v ? 'yes' : 'no', null, {
      get:(n, m) => m[n.id] === undefined ? undefined : n.band !== undefined && typeof m[n.id] === 'number' ? !!(m[n.id] & n.band) !== !!n.inv
        : n.val !== undefined ? (m[n.id] === n.val) !== !!n.inv : !!m[n.id] !== !!n.inv
    }),
    numflag:typed((n, v) => (n.c[v] || [])[0] || ''),
    enm:typed((n, v, c, m) => label(n.values, +v, c, m) ?? (kids(n).length ? show(clone(first(n), { id:n.id }), v, c, m) : v === NONE ? '' : 'unknown (' + v + ')'),
      (n, s, c, m) => {
        const hit = pick(n, s, c, m)
        if (hit !== undefined) return n.id && n.id[0] === 'b' ? !!hit : hit
        return kids(n).length ? parse(clone(first(n), { id:n.id }), s, c, m) : fail(s + ' is not a choice here')
      }),
    set:several, multibits:{
      get:(n, m) => several.get(n, m), put:(n, v, m) => several.put(n, v, m),
      show:(n, v, c, m) => several.show(bitlist(n), v, c, m), parse:(n, s, c, m) => several.parse(bitlist(n), s, c, m)
    },
    interval:typed((n, v, c, m) => label(n.values, v, c, m) ?? clock(v / (n.scale || 1)),
      (n, s, c, m) => pick(n, s, c, m) ?? Math.round(seconds(s) * (n.scale || 1))),
    age:typed((n, v, c) => clock(Math.abs(Math.round(v / (n.scale || 1)) - c.clock.uptime))),
    clocktime:typed((n, v) => clock(v), (n, s) => Math.round(seconds(s))),
    clockdate:typed((n, v) => day(v), (n, s) => momentValue(s)),
    // A relative time counts from the router's start. All others are the router's own wall clock.
    dateandtime:typed((n, v, c) => n.relative ? moment(c.clock.time + c.clock.offset - c.clock.uptime + Math.floor(v / (n.scale || 1))) : moment(v / (n.scale || 1)),
      (n, s) => momentValue(s) * (n.scale || 1)),
    timezone:typed((n, v) => {
      const at = signed({ id:'u0' }, v), size = Math.abs(at)
      return (at < 0 ? '-' : '+') + clock(size).slice(0, 5)
    }, (n, s) => {
      const m = /^([+-]?)(\d\d?):?(\d\d)$/.exec(s.trim()) || fail('Enter an offset such as +02:00')
      return uint((m[1] === '-' ? -1 : 1) * (m[2] * 3600 + m[3] * 60))
    }),
    ipaddr:typed((n, v) => ip4(v), (n, s) => ip4Value(s)), ip6addr:typed((n, v) => ip6(v), (n, s) => ip6Value(s)),
    netmask:typed((n, v) => bitsOf(v) < 0 ? ip4(v) : String(bitsOf(v)), (n, s) => {
      const text = s.trim().replace(/^\//, '')
      return text.includes('.') ? ip4Value(text) : /^\d+$/.test(text) && text <= 32 ? maskOf(+text) : fail('Enter a prefix length of 0 to 32 or a mask')
    }),
    macaddr:typed((n, v) => mac(v), (n, s) => macValue(s)), raw:typed((n, v) => v, (n, s) => {
      const hex = s.trim().toLowerCase().replace(/^0x|[\s:]/g, '')
      return /^([0-9a-f]{2})*$/.test(hex) ? hex : fail('Enter pairs of hexadecimal digits')
    }),
    network:{
      get:(n, m) => m[n.id] === undefined ? undefined : [m[n.id], n.maskid ? m[n.maskid] ?? (n.range ? m[n.id] : NONE) : undefined],
      put:(n, v, m) => { m[n.id] = v[0]; if (n.maskid) m[n.maskid] = v[1] }, show:networkText, parse:network
    },
    network6:{
      get:(n, m) => m[n.id] === undefined ? undefined : [m[n.id], n.maskid ? m[n.maskid] ?? 128 : 128],
      put:(n, v, m) => { m[n.id] = v[0]; if (n.maskid) m[n.maskid] = n.maskid[0] === 'a' ? sixMask(v[1]) : v[1] },
      show:(n, v) => ip6(v[0]) + '/' + (typeof v[1] === 'string' ? sixBits(v[1]) : v[1]),
      parse:(n, s) => {
        const [ip, bits] = s.trim().split('/')
        return [ip6Value(ip), bits === undefined ? n.deflen ?? 128 : /^\d+$/.test(bits) && bits <= 128 ? +bits : fail('The prefix length is 0 to 128')]
      }
    },
    macnetwork:{
      get:(n, m) => m[n.id] === undefined ? undefined : [m[n.id], m[n.maskid] ?? 'ffffffffffff'],
      put:(n, v, m) => { m[n.id] = v[0]; m[n.maskid] = v[1] },
      show:(n, v) => mac(v[0]) + (v[1] === 'ffffffffffff' ? '' : '/' + mac(v[1])),
      parse:(n, s) => { const [a, b] = s.split('/'); return [macValue(a), b ? macValue(b) : 'ffffffffffff'] }
    },
    ipaddrandport:{
      get:(n, m) => m[n.id] === undefined ? undefined : [m[n.id], m[n.portid]], put() {},
      show:(n, v) => (typeof v[0] === 'string' ? ip6(v[0]) : ip4(v[0])) + (v[1] ? ':' + v[1] : '')
    },
    addr:{
      // Inside a list the item itself is the address.
      get:(n, m) => n.id ? m[n.id] : Object.keys(ADDRESS).some(k => m[ADDRESS[k]] !== undefined) ? m : undefined,
      put:(n, v, m) => { if (n.id) m[n.id] = v; else Object.assign(m, v) }, show:addressText, parse:addressValue
    },
    numberrange:range, integerrange:range,
    timerange:{ ...range, show:(n, v) => v.map(clock).join('-'), parse:(n, s) => {
      const ends = s.split('-').map(x => Math.round(seconds(x)))
      return ends.length !== 2 ? fail('Enter two times such as 08:00:00-17:00:00') : ends[1] < ends[0] ? fail('The end of the range is before its start') : ends
    } },
    numberrangelist:typed((n, v) => {
      const out = []
      for (let i = 0; i < v.length; i += 2) out.push(v[i] === v[i + 1] ? whole.show(n, v[i]) : whole.show(n, v[i]) + '-' + whole.show(n, v[i + 1]))
      return out.join(',')
    }, (n, s) => s.split(',').flatMap(part => {
      const edges = range.parse(clone(n, { type:'numberrange' }), part)
      return edges.some(x => x < (n.min ?? 0) || x > (n.max ?? NONE)) ? fail('Use numbers from ' + (n.min ?? 0) + ' to ' + n.max) : edges
    })),
    multitristate:{
      get:(n, m) => m[n.id] === undefined || n.optid && !m[n.optid] ? undefined : [m[n.id], m[n.maskid] ?? 0],
      put:(n, v, m) => { m[n.id] = v[0]; m[n.maskid] = v[1]; if (n.optid) m[n.optid] = v[1] !== 0 },
      show:(n, v, c, m) => choices(first(n).values, c, m).filter(([i]) => v[1] >>> i & 1).map(([i, name]) => (v[0] >>> i & 1 ? '' : '!') + name).join(', ')
    },
    multitristatearray:{
      get:(n, m) => m[n.id] === undefined && m[n.oid] === undefined ? undefined : [m[n.id] || [], m[n.oid] || []],
      put:(n, v, m) => { m[n.id] = v[0]; m[n.oid] = v[1] },
      show:(n, v, c, m) => [...v[0].map(i => label(first(n).values, i, c, m)), ...v[1].map(i => '!' + label(first(n).values, i, c, m))].join(', ')
    },
    numbertable:typed((n, v, c, m) => {
      const out = [], size = kids(n).length
      for (let i = 0; i + size <= v.length; i += size) out.push(kids(n).map((x, k) => {
        const spot = parseInt(x.id.slice(1), 16)
        return x.hide ? '' : show(x, v[i + spot], c, m)
      }).filter(Boolean).join(' '))
      return out.join(', ')
    }),
    hyperlink:typed((n, v, c) => c.names(n.path).get(v)?.name ?? ''),
    lookup:{ get:(n, m, c) => c && c.lookup ? c.lookup(n, m) : undefined, put() {}, show:(n, v) => v },
    objtype:{ get:(n, m, c) => c && c.kind ? c.kind(m) : undefined, put() {}, show:(n, v) => v },
    message:typed(() => ''), graph:typed(() => ''), tristate:whole, label:{ get:() => undefined, put() {}, show:() => '' },
    // ---- types that wrap others ----
    opt:{
      get:(n, m, c) => {
        if (n.id && !!m[n.id] === !!n.inv) return undefined
        const inner = first(n), v = get(inner, m, c)
        return !n.id && v !== undefined && isAbsent(inner, v) ? undefined : v
      },
      put:(n, v, m, c) => { if (n.id) m[n.id] = !n.inv; put(first(n), v, m, c) },
      show:(n, v, c, m) => show(first(n), v, c, m), parse:(n, s, c, m) => parse(first(n), s, c, m)
    },
    not:{
      get:(n, m, c) => {
        if (!kids(n).length) return m[n.id] === undefined ? undefined : !m[n.id]
        const v = get(first(n), m, c)
        return v === undefined ? undefined : { not:!!m[n.id], v }
      },
      put:(n, v, m, c) => {
        if (!kids(n).length) m[n.id] = !v
        else { m[n.id] = v.not; put(first(n), v.v, m, c) }
      },
      show:(n, v, c, m) => kids(n).length ? (v.not ? '!' : '') + show(first(n), v.v, c, m) : v ? 'yes' : 'no',
      parse:(n, s, c, m) => ({ not:s.trim().startsWith('!'), v:parse(first(n), s.trim().replace(/^!\s*/, ''), c, m) })
    },
    union:{
      get:(n, m, c) => {
        for (let i = 0; i < n.c.length; i++) {
          const v = get(n.c[i], m, c)
          if (v !== undefined && !isAbsent(n.c[i], v) && !(n.c[i].type === 'string' && v === '')) return { i, v }
        }
        return undefined
      },
      put:(n, v, m, c) => put(n.c[v.i], v.v, m, c), show:(n, v, c, m) => show(n.c[v.i], v.v, c, m),
      parse:(n, s, c, m) => {
        let last = 'Enter a valid value'
        // A word from a list wins over a type that takes any text.
        const order = n.c.map((x, i) => i).sort((a, b) => (n.c[b].values ? 1 : 0) - (n.c[a].values ? 1 : 0) || a - b)
        for (const i of order) {
          try { const v = parse(n.c[i], s, c, m); check(n.c[i], v, c, m); return { i, v } } catch (e) { last = e.message }
        }
        return fail(last)
      }
    },
    tuple:{
      get:(n, m, c) => {
        const v = n.c.map(x => get(x, m, c))
        return v.every(x => x === undefined) ? undefined : v
      },
      put:(n, v, m, c) => n.c.forEach((x, i) => { if (v[i] !== undefined) put(x, v[i], m, c) }),
      show:(n, v, c, m) => {
        const parts = n.c.map((x, i) => v[i] === undefined || x.nonpublic ? '' : show(x, v[i], c, m) + (x.postfix && x.type !== 'numbar' ? ' ' + x.postfix : ''))
        while (parts.length && parts[parts.length - 1] === '') parts.pop()
        return parts.length ? (n.prefix || '') + parts.join(n.sep ?? '/') : ''
      },
      parse:(n, s, c, m) => {
        const parts = s.split(n.sep ?? '/')
        return n.c.map((x, i) => {
          const text = i === n.c.length - 1 ? parts.slice(i).join(n.sep ?? '/') : parts[i]
          return text ? parse(x, text, c, m) : undefined
        })
      }
    },
    group:{
      get:(n, m, c) => n.id && !m[n.id] ? undefined : types.tuple.get(n, m, c),
      put:(n, v, m, c) => { if (n.id) m[n.id] = true; types.tuple.put(n, v, m, c) },
      show:(n, v, c, m) => types.tuple.show(clone(n, { sep:' ' }), v, c, m)
    },
    prefix:{ get:(n, m, c) => get(first(n), m, c), put() {}, show:(n, v, c, m) => n.name + show(first(n), v, c, m) }
  }

  const sixBits = hex => [...hex].reduce((sum, x) => sum + [0, 1, 1, 2, 1, 2, 2, 3, 1, 2, 2, 3, 2, 3, 3, 4][parseInt(x, 16)], 0)
  const sixMask = bits => Array.from({ length:32 }, (_, i) => (15 << 4 - Math.min(4, Math.max(0, bits - i * 4)) & 15).toString(16)).join('')

  // ---- lists: each item is a message of its own, whatever the wire layout ----
  const isList = n => /^multi/.test(n.type) && !['multilinestring', 'multibits', 'multitristate', 'multitristatearray'].includes(n.type) || n.type === 'stringarray'
  /** The description of one item. Its identifiers name the parts of the item's message. */
  function item(n) {
    const inner = first(n), letter = n.id ? n.id[0].toLowerCase() : ''
    if (n.type === 'multi') return inner
    if (n.type === 'multituple') return clone(n, { type:'tuple', id:undefined, sep:n.sep ?? ' ', c:n.c.map((x, i) => clone(item(x), { id:x.id[0].toLowerCase() + i, name:x.name })) })
    if (n.type === 'multinumberrange') return clone(inner, { type:inner.type === 'tuple' && first(inner).type === 'interval' ? 'timerange' : 'numberrange', id:'u0', highid:'u1' })
    if (n.type === 'multinetwork') return clone(inner, { type:'network', id:'u0', maskid:n.maskid || inner.range ? 'u1' : undefined })
    if (n.type === 'multinetwork6') return clone(inner, { type:'network6', id:'a0', maskid:n.maskid ? n.maskid[0].toLowerCase() + '1' : undefined })
    if (n.type === 'multimacnetwork') return clone(inner, { type:'macnetwork', id:'r0', maskid:'r1' })
    return clone(inner, { type:kids(n).length ? inner.type : { multistring:'string', stringarray:'string', multiipaddr:'ipaddr', multiip6addr:'ip6addr' }[n.type] || 'number', id:letter + '0' })
  }
  function items(n, m) {
    if (n.type === 'multituple') {
      const lists = n.c.map(x => m[x.id] || []), size = Math.max(0, ...lists.map(x => x.length))
      return n.c.every(x => m[x.id] === undefined) ? undefined
        : Array.from({ length:size }, (_, i) => Object.fromEntries(n.c.map((x, k) => [x.id[0].toLowerCase() + k, lists[k][i]]).filter(x => x[1] !== undefined)))
    }
    const v = m[n.id], letter = n.id[0].toLowerCase()
    if (v === undefined) return undefined
    if (n.type === 'multi') return v
    const second = n.id2 || n.maskid
    if (second) return v.map((x, i) => ({ [letter + 0]:x, [second[0].toLowerCase() + 1]:(m[second] || [])[i] ?? x }))
    if (n.type === 'multinumberrange' || n.type === 'multinetwork' && first(n).range) {
      const out = []
      for (let i = 0; i < v.length; i += 2) out.push({ u0:v[i], u1:v[i + 1] })
      return out
    }
    return v.map(x => ({ [letter + 0]:x }))
  }
  function pack(n, list, m) {
    if (n.optid) m[n.optid] = list.length > 0
    if (n.type === 'multituple') return n.c.forEach((x, k) => { m[x.id] = list.map(row => row[x.id[0].toLowerCase() + k]) })
    const letter = n.id[0].toLowerCase(), second = n.id2 || n.maskid
    if (n.type === 'multi') m[n.id] = list
    else if (second) {
      m[n.id] = list.map(x => x[letter + 0])
      m[second] = list.map(x => x[second[0].toLowerCase() + 1])
    } else if (n.type === 'multinumberrange' || n.type === 'multinetwork' && first(n).range) m[n.id] = list.flatMap(x => [x.u0, x.u1])
    else m[n.id] = list.map(x => x[letter + 0])
  }
  const list = {
    get:(n, m) => {
      const v = items(n, m)
      return n.optid && m[n.optid] === false ? undefined : v
    },
    put:(n, v, m) => pack(n, v, m),
    show:(n, v, c) => {
      const one = item(n)
      return v.map(x => { const value = get(one, x, c); return value === undefined ? '' : show(one, value, c, x) }).filter(Boolean).join(', ')
    },
    parse:(n, s, c) => s.split(',').map(x => x.trim()).filter(Boolean).map(x => {
      const one = item(n), message = {}
      put(one, parse(one, x, c, message), message, c)
      return message
    })
  }

  const handler = n => isList(n) ? list : types[n.type]
  /** An address, a number or a time that stands for "not set". */
  function isAbsent(n, v) {
    if (n.zeroinvalid && (v === 0 || /^0+$/.test(v) && typeof v === 'string' && n.type !== 'string' || Array.isArray(v) && v[0] === 0 && !v[1])) return true
    if (n.optval !== undefined && v === n.optval) return true
    // An optional number whose default is out of its own range uses that default for "not set".
    if (n.opt && v === n.def && ['number', 'unit', 'interval'].includes(n.type) && (v < (n.low ?? n.min) || v > (n.high ?? n.max))) return true
    return (v === NONE || v === 0x80000000) && n.def === v && !(n.values && n.type === 'enm')
  }
  function get(n, m, c) {
    const type = handler(n)
    if (!type) return undefined
    const v = type.get(n, m, c)
    return v !== undefined && (n.opt || n.optval !== undefined) && isAbsent(n, v) ? undefined : v
  }
  function put(n, v, m, c) {
    const type = handler(n)
    if (!type) return
    if (v === undefined) {
      if (n.type === 'opt' && n.id) m[n.id] = !!n.inv
      else if (n.type === 'group' && n.id) m[n.id] = false
      else if (n.optval !== undefined) m[n.id] = n.optval
      else if (n.optid) m[n.optid] = false
      return
    }
    type.put(n, v, m, c)
  }
  function show(n, v, c, m) {
    const type = handler(n)
    if (!type || !type.show || v === undefined || v === null) return ''
    if (n.values && !['enm', 'set', 'interval', 'string'].includes(n.type)) {
      const name = label(n.values, v, c, m)
      if (name !== undefined) return String(name)
    }
    const s = String(type.show(n, v, c, m))
    return s && n.inlinepostfix ? s + n.inlinepostfix : s
  }
  function parse(n, s, c, m) {
    const type = handler(n)
    if (!type || !type.parse) fail('This field takes no text')
    if (n.values && !['enm', 'set', 'interval', 'string'].includes(n.type)) {
      const id = pick(n, s, c, m)
      if (id !== undefined) return id
    }
    if (n.inlinepostfix && s.trim().endsWith(n.inlinepostfix)) s = s.trim().slice(0, -n.inlinepostfix.length)
    return type.parse(n, s, c, m)
  }
  /** Text of a field in a message, with its unit. A column says the unit in its head, and asks for the bare value. */
  function text(n, m, c, bare) {
    const v = get(n, m, c)
    if (v === undefined) return ''
    const s = show(n, v, c, m)
    return s && n.postfix && !bare ? s + ' ' + n.postfix : s
  }

  /** Throw when a value is outside what the description allows. */
  function check(n, v, c, m) {
    if (v === undefined) return
    if (n.type === 'opt') return check(first(n), v, c, m)
    if (n.type === 'not') return kids(n).length ? check(first(n), v.v, c, m) : undefined
    if (n.type === 'union') return check(n.c[v.i], v.v, c, m)
    if (n.type === 'tuple' || n.type === 'group') return n.c.forEach((x, i) => check(x, v[i], c, m))
    if (isList(n)) {
      const one = item(n)
      if (n.max && v.length > n.max) fail('Use at most ' + n.max + ' entries')
      return v.forEach(x => check(one, get(one, x, c), c, x))
    }
    if (n.type === 'string' || n.type === 'secret' || n.type === 'password') {
      const size = new TextEncoder().encode(v).length
      if (n.min && size < n.min && (v || !n.opt)) fail(v ? 'Use at least ' + n.min + ' characters' : 'Enter a value')
      if (n.max && size > n.max) fail('Use at most ' + n.max + ' characters')
      if (n.strict && n.values && v && pick(n, v, c, m) === undefined) fail(v + ' is not a choice here')
      return
    }
    if (n.values && label(n.values, v, c, m) !== undefined) return
    const edges = Array.isArray(v) && /range$/.test(n.type) ? v : ['number', 'integer', 'interval', 'fixedpoint', 'decimal', 'bigdecimal', 'unit', 'as'].includes(n.type) ? [v] : []
    const sign = n.type === 'integer' || n.type === 'integerrange' || n.type === 'fixedpoint'
    const plainly = x => sign ? number(signed({ id:'u0' }, x)) : number(x)
    const low = n.low ?? n.min, high = n.high ?? n.max
    const said = x => show(clone(n, { values:undefined, type:n.type === 'numberrange' ? 'number' : n.type === 'integerrange' ? 'integer' : n.type }), x, c, m)
    for (const x of edges) {
      if (low !== undefined && plainly(x) < plainly(low) && !(sign && plainly(low) > plainly(high ?? low))) fail('The lowest value is ' + said(low))
      if (high !== undefined && plainly(x) > plainly(high)) fail('The highest value is ' + said(high))
    }
  }

  /** What a new item starts with, or undefined. */
  function initial(n, c) {
    if (n.type === 'opt' || n.type === 'group' && n.id) return undefined
    if (n.type === 'not') return kids(n).length ? undefined : n.def === undefined ? undefined : !n.def
    if (n.type === 'union') {
      for (let i = 0; i < n.c.length; i++) {
        const v = initial(n.c[i], c)
        if (v !== undefined) return { i, v }
      }
      return undefined
    }
    if (n.type === 'tuple' || n.type === 'group') {
      const v = n.c.map(x => initial(x, c))
      // The end of a time from midnight is no use without its start.
      return v.every(x => x === undefined) ? undefined : v.map((x, i) => x === undefined && ['number', 'interval'].includes(n.c[i].type) ? 0 : x)
    }
    if (n.defuser) return c.user
    if (n.policydef) {
      // A new script may do everything its author may.
      const all = choices(n.values, c, {}).map(([id]) => id)
      return all.length ? all : undefined
    }
    if (n.todaydef) return Math.floor((c.clock.time + c.clock.offset) / 86400) * 86400
    if (n.nowdef) return (c.clock.time + c.clock.offset) % 86400
    if (n.randomdef) return '02' + Array.from(crypto.getRandomValues(new Uint8Array(5)), x => x.toString(16).padStart(2, '0')).join('')
    if (n.deflow !== undefined) return [n.deflow, n.defhigh ?? n.deflow]
    if (n.def === undefined) return undefined
    if (isList(n)) return Array.isArray(n.def) ? items(n, { [n.id]:n.def }) : undefined
    if (n.opt && isAbsent(n, n.def)) return undefined
    // A number for a field of six bytes fills every byte with it.
    const value = n.id && n.id[0] === 'b' ? !!n.def : n.type === 'macaddr' && typeof n.def === 'number' ? n.def.toString(16).padStart(2, '0').repeat(6) : n.def
    const message = { [n.id]:value }
    return handler(n) ? handler(n).get(n, message, c) : undefined
  }

  /** How a request names a field it clears: the wire type in the top byte and the number of the field. */
  function marks(n) {
    const found = n.id && typeof n.id === 'string' ? [WIRE[n.id[0]] * 0x1000000 + parseInt(n.id.slice(1), 16)] : []
    if (['opt', 'not', 'union', 'tuple', 'multituple'].includes(n.type) || !found.length) kids(n).forEach(x => found.push(...marks(x)))
    return found
  }

  return { kids, first, clone, get, put, show, text, parse, check, initial, marks, label, choices, sources, isList, item, types, handler, isAbsent,
    ip4, ip4Value, order, ip6, ip6Value, mac, clock, seconds, bytes, rate, grouped, number, signed }
})()
