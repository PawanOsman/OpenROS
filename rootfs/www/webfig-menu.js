// Copyright (c) 2026 OpenROS contributors
// SPDX-License-Identifier: MIT
// https://github.com/PawanOsman/OpenROS
'use strict'

// Registry rows describe device capabilities. Local entries only fill gaps for
// management endpoints that predate the registry and for web-only utilities.
const WebMenu = (() => {
  const labels = {
    '.id':'ID', 'mac-address':'MAC Address', 'dst-address':'Destination', 'src-address':'Source',
    'dst-port':'Destination Port', 'src-port':'Source Port', 'persistent-keepalive':'Keepalive (s)',
    'vlan-id':'VLAN ID', 'mtu':'MTU', 'uid':'UID', dns:'DNS', size_kb:'Size (KiB)', cpu:'CPU',
    'on-event':'On Event', 'src-address-list':'Source Address List','dst-address-list':'Destination Address List',
    'in-interface':'Input Interface','out-interface':'Output Interface', 'dhcp-option-set':'DHCP Option Set',
    'dhcp-option':'DHCP Option', 'dns-server':'DNS Servers','active-mac-address':'Active MAC Address',
    'rx':'Rx', 'tx':'Tx', 'client-id':'Client ID', 'use-peer-dns':'Use Peer DNS', 'ntp-server':'NTP Servers',
    'address-pool':'Address Pool', 'lease-time':'Lease Time', 'next-pool':'Next Pool',
    'valid-server':'Valid Servers', 'unknown-server':'Unknown Servers', 'on-alert':'On Alert'
  }
  function title(key) {
    return Object.hasOwn(labels,key) ? labels[key] : key.replace(/[-_]/g,' ').replace(/\b\w/g,c=>c.toUpperCase())
  }
  const pathPattern = /^[a-z0-9][a-z0-9_.-]*(?:\/[a-z0-9][a-z0-9_.-]*)*$/i
  const wordList = value => Array.isArray(value) ? value : String(value || '').split(/\s+/).filter(Boolean)
  const sensitive = key => /(^|[._-])(password|passphrase|private[-_]key|pre[-_]?shared[-_]key|secret|psk|tcp-md5-key|auth-key|encryption-key|shared-key|access-token)([._-]|$)/i.test(key)
  const legacy = new Map()
  function page(group, menu, tab, path, columns, options={}) {
    const keys = wordList(columns)
    const add = wordList(options.add), edit = wordList(options.edit)
    const form = [...add,...edit]
    const fields = new Set([...keys,...form.map(s=>s.replace(/!$/,''))])
    const actions = ['print']
    if (add.length) actions.push('add')
    if (edit.length) actions.push('set')
    if (options.remove) actions.push('remove')
    if (options.run) actions.push('run')
    const descriptors = Array.from(fields,key=>({
      key, label:title(key), required:form.includes(key+'!'),
      ro:!form.includes(key) && !form.includes(key+'!'),
      addOnly:!edit.includes(key) && !edit.includes(key+'!'),
      type:['disabled','allow-remote-requests'].includes(key)?'bool':
           ['source','on-event'].includes(key)?'multilinestring':'string'
    }))
    legacy.set(path,{group,menu,tab,path,columns:keys,fields:descriptors,actions,
      single:!!options.single,hint:options.hint || '',local:options.local})
  }
  const editable = (add,edit='') => ({add,edit,remove:true})
  const fw = 'chain! action! protocol in-interface out-interface src-address dst-address src-address-list dst-address-list src-port dst-port connection-state'
  const script = 'name! source! policy comment'
  const schedule = 'name! on-event! start-date start-time interval days disabled policy comment'
  const server = 'name! interface! address-pool! lease-time gateway dns disabled'
  page('','Interfaces','Interface','interface','name type state mtu mac-address address',{edit:'mtu! disabled'})
  page('','Interfaces','VLAN','interface/vlan','name vlan-id interface running mtu',editable('name! vlan-id! interface! disabled'))
  page('','WireGuard','WireGuard','interface/wireguard','name listen-port public-key',
    {...editable('name! listen-port'),hint:'New keys are generated on the router. Only the public key is displayed.'})
  page('','WireGuard','Peers','interface/wireguard/peers','interface allowed-address endpoint persistent-keepalive public-key',
    editable('interface! public-key! allowed-address! endpoint persistent-keepalive'))
  page('','Bridge','Bridge','interface/bridge','name running mtu disabled',editable('name! disabled'))
  page('','Bridge','Ports','interface/bridge/port','interface bridge',editable('interface! bridge!'))
  page('IP','Addresses','','ip/address','address network interface dynamic',editable('address! interface!'))
  page('IP','DHCP Client','','ip/dhcp-client','interface status address disabled',{edit:'disabled'})
  page('IP','DHCP Server','DHCP','ip/dhcp-server','name interface address-pool lease-time gateway dns disabled',
    editable(server,server.replace('interface! ','')))
  page('IP','DHCP Server','Networks','ip/dhcp-server/network','address gateway dns',editable('address! gateway dns','gateway dns'))
  page('IP','DHCP Server','Leases','ip/dhcp-server/lease','address mac-address host-name server status dynamic',
    {...editable('address! mac-address! server'),hint:'Add a static reservation using an IPv4 address and a unicast MAC address.'})
  page('IP','DNS','','ip/dns','servers allow-remote-requests',{single:true,edit:'servers! allow-remote-requests'})
  page('IP','Firewall','Filter Rules','ip/firewall/filter','chain action protocol src-address dst-address dst-port comment',editable(fw+' comment'))
  page('IP','Firewall','NAT','ip/firewall/nat','chain action protocol dst-port to-addresses to-ports comment',editable(fw+' to-addresses to-ports comment'))
  page('IP','Firewall','Address Lists','ip/firewall/address-list','list address comment',editable('list! address! comment'))
  page('IP','Neighbors','','ip/neighbor','interface address mac-address')
  page('IP','Pool','','ip/pool','name ranges',editable('name! ranges!'))
  page('IP','Routes','','ip/route','dst-address gateway interface dynamic',editable('dst-address! gateway interface'))
  page('IP','Services','','ip/service','service state')
  page('IPv6','Addresses','','ipv6/address','address interface dynamic',editable('address! interface!'))
  page('IPv6','Routes','','ipv6/route','dst-address gateway interface dynamic',editable('dst-address! gateway interface'))
  page('System','Clock','','system/clock','',{single:true})
  page('System','Identity','','system/identity','name',{single:true,edit:'name!'})
  page('System','Packages','','system/package','name version size_kb')
  page('System','Resources','','system/resource','',{single:true})
  page('System','Scheduler','','system/scheduler','name interval next-run run-count last-status policy disabled',
    {...editable(schedule,schedule),run:true})
  page('System','Scripts','','system/script','name owner policy run-count last-started comment',
    {...editable(script,script),run:true,hint:'Scripts run in the OpenROS interpreter with their configured permissions.'})
  page('System','Storage','','storage','',{single:true})
  page('System','Users','','user','name uid')
  page('','Log','','log','topics message')
  page('OpenROS','Overview','','overview','',{local:'overview'})
  page('OpenROS','Menu Catalog','','catalog','group menu tab package module status path',{local:'catalog'})
  page('OpenROS','Feature Map','','features','area implementation command',{local:'features'})
  page('OpenROS','Management Console','','console','',{local:'console'})

  const preferences = {
    'ip/firewall/filter':'numbers disabled chain action protocol src-address dst-address dst-port comment',
    'ip/firewall/nat':'numbers disabled chain action protocol dst-port to-addresses to-ports comment',
    'ip/firewall/address-list':'disabled list address comment',
    'ip/dhcp-server':'name interface relay lease-time address-pool dhcp-option-set authoritative disabled',
    'ip/dhcp-server/network':'address gateway netmask dns-server dns domain wins-server ntp-server dhcp-option dhcp-option-set',
    'ip/dhcp-server/lease':'address mac-address client-id host-name server status expires-after last-seen dynamic',
    'ip/dhcp-server/option':'name code value raw-value force comment',
    'ip/dhcp-server/option/sets':'name options comment',
    'ip/dhcp-server/matcher':'name server code value matching-type address-pool option-set disabled',
    'ip/dhcp-server/alert':'interface valid-server alert-timeout unknown-server status disabled',
    'system/package':'name version source-package status installed scheduled size missing size_kb',
    'system/package/bundles':'name status default bundled components missing',
    'system/package/components':'name module version size_kb'
  }
  const refs = {
    interface:'interface', 'in-interface':'interface', 'out-interface':'interface',
    bridge:'interface/bridge', 'address-pool':'ip/pool', 'next-pool':'ip/pool',
    'dhcp-option-set':'ip/dhcp-server/option/sets', 'option-set':'ip/dhcp-server/option/sets',
    'dhcp-option':'ip/dhcp-server/option', 'list':'interface/list'
  }
  function field(raw,path) {
    const key=raw.key
    const reference = raw.reference || (key==='list' && path!=='interface/list/member'?null:refs[key]) ||
      (key==='options' && path==='ip/dhcp-server/option/sets' ? 'ip/dhcp-server/option' : null) ||
      (key==='server' && path.startsWith('ip/dhcp-server/') ? 'ip/dhcp-server' : null)
    const secret = !!raw.secret || !!raw.writeOnly || raw.type==='password' || sensitive(key)
    return {...raw,label:raw.label || title(key),secret,reference,
      choices: Array.isArray(raw.choices) ? raw.choices.map(String) : []}
  }

  function normalize(raw) {
    const path=raw.path, fallback=legacy.get(path)
    const actions=[...new Set(wordList(raw.actions).filter(k=>/^[a-z0-9][a-z0-9_-]*$/i.test(k)))]
    const list=Array.isArray(raw.fields)?raw.fields:(fallback?.fields || [])
    const fields=list.filter(f=>f && typeof f.key==='string' && f.key!=='.id').map(f=>field(f,path))
    const index=new Map(fields.map(f=>[f.key,f]))
    const all=fields.filter(f=>!f.secret && !f.actionOnly).map(f=>f.key)
    const requested=wordList(raw.columns || preferences[path] || fallback?.columns)
    const preferred=requested.filter(k=>all.includes(k))
    const columns=preferred.length?preferred:all.filter(k=>!['contents','source','on-event'].includes(k)).slice(0,10)
    const menu=raw.menu || fallback?.menu || title(path.split('/').pop())
    const tab=raw.tab || ''
    const group=raw.group || ''
    const unavailable=!actions.length || raw.status==='unavailable'
    const status=unavailable?'Unavailable':raw.status==='configuration-only'?'Configuration only':
      actions.every(a=>a==='print' || a==='getall')?'Read only':'Managed'
    return {path,group,menu,tab,name:tab || menu,package:raw.package || '',module:raw.module || '',
      window:JSON.stringify([group,menu]),fields,index,all,actions,
      single:!!raw.single,status,unavailable,columns:columns.length?columns:all.slice(0,10),
      panes:raw.panes || {},sourceFields:raw.sourceFields || [],sourceActions:raw.sourceActions || [],
      hint:raw.hint || fallback?.hint || '',local:raw.local}
  }

  function build(entries) {
    const pages=new Map()
    for (const raw of entries) {
      if (!raw || typeof raw.path!=='string' || !pathPattern.test(raw.path) || pages.has(raw.path)) continue
      if (legacy.get(raw.path)?.local) continue
      pages.set(raw.path,normalize(raw))
    }
    for (const [path,raw] of legacy) if (!pages.has(path)) pages.set(path,normalize(raw))
    return pages
  }
  return {build,title,sensitive}
})()
