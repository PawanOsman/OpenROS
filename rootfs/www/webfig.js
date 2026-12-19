// Copyright (c) 2026 OpenROS contributors
// SPDX-License-Identifier: MIT
// https://github.com/PawanOsman/OpenROS
'use strict'
const $ = id => document.getElementById(id)
function node(tag, text = '', cls = '') {
  const e = document.createElement(tag)
  e.textContent = text
  e.className = cls
  return e
}
function button(label, click, cls = '') {
  const b = node('button', label, cls)
  b.type = 'button'
  b.onclick = click
  return b
}
function panel(title) {
  const box = node('div', '', 'panel')
  if (title) box.append(node('h2', title))
  return box
}
async function request(path, method = 'GET', body) {
  const headers = {'X-OpenROS-Request':'1', 'Content-Type':'application/json'}
  const r = await fetch(path, {method, credentials:'same-origin', cache:'no-store', headers,
    body:body === undefined ? undefined : JSON.stringify(body)})
  if (r.status === 401) throw Error('Sign in again to continue.')
  const data = await r.json()
  if (!r.ok) throw Error(data.error || 'Request failed (' + r.status + ')')
  return data
}

const {title,sensitive} = WebMenu
let pages, current, rows = [], generation = 0, timer, order, ascending = true, saving = false
let columns = [], pageSize = 50, offset = 0, selected = null
let draftReview=null
const windows = new Map()
const groups = new Map()
const expanded = new Set()
const preferences = new Map()
const yes = value => ['yes','true','1','on'].includes(String(value).toLowerCase())
const label = (key,p=current) => p?.index.get(key)?.label || title(key)
const has = action => current.actions.includes(action)
const route = p => '/rest/'+p.path
const pageName = p => [p.group,p.menu,p.tab===p.menu?'':p.tab].filter(Boolean).join(' / ')
const hidden = key => sensitive(key) || current?.index.get(key)?.secret

async function loadMenu() {
  let entries=[]
  try {
    const schema=await request('/api/sections')
    if (!Array.isArray(schema)) throw Error('Invalid section registry')
    entries=schema
  } catch (error) {
    $('catalogWarning').hidden=false
    $('catalogWarning').textContent='Device menu unavailable. Showing built-in pages. '+error.message
  }
  pages=WebMenu.build(entries)
  const omitted=new Set(entries.filter(p=>p.hiddenInMenu).map(p=>p.path))
  document.body.classList.toggle('compact',entries.some(p=>p.compact))
  const packages=new Set()
  for (const p of pages.values()) {
    if (omitted.has(p.path)) continue
    if (p.package) packages.add(p.package)
    if (!windows.has(p.window)) windows.set(p.window,[])
    windows.get(p.window).push(p)
    // A window without a group belongs directly on the main menu.
    const id=p.group || p.window
    if (!groups.has(id)) groups.set(id,{name:p.group,menus:new Set()})
    groups.get(id).menus.add(p.window)
  }
  if (packages.size) {
    for (const name of [...packages].sort()) $('packages').add(new Option(name,name))
    $('packages').hidden=false
  }
  window.addEventListener('hashchange',()=>loadPage())
  await loadPage()
}

function linkTo(p,text,cls='') {
  const a=node('a',text,cls)
  a.href='#'+p.path
  a.title=pageName(p)
  if (p===current) a.setAttribute('aria-current','page')
  a.onclick=()=>{
    if (p===current) setRail(false)
    if (p.group) expanded.add(p.group)
  }
  return a
}
function setRail(open) {
  $('rail').classList.toggle('open',open)
  $('menu').setAttribute('aria-expanded',String(open))
}
function navigation() {
  const nav=$('nav'), search=$('jump').value.trim().toLowerCase(), pkg=$('packages').value
  const old=nav.scrollTop
  nav.replaceChildren()
  for (const group of groups.values()) {
    const entries=[]
    for (const key of group.menus) {
      const tabs=windows.get(key).filter(p=>(!pkg || p.package===pkg) &&
        (!search || [pageName(p),p.path,p.package,...p.fields.map(f=>f.label)].join(' ').toLowerCase().includes(search)))
      if (!tabs.length) continue
      if (search) {
        for (const tab of tabs) entries.push(linkTo(tab,[tab.menu,tab.tab!==tab.menu?tab.tab:''].filter(Boolean).join(' · ')))
      } else {
        const tab=tabs.includes(current)?current:tabs[0]
        const link=linkTo(tab,tab.menu)
        if (tabs.length>1) link.append(node('span',String(tabs.length),'tab-count'))
        entries.push(link)
      }
    }
    if (!entries.length) continue
    if (!group.name) {
      nav.append(...entries)
      continue
    }
    const box=node('details'), summary=node('summary',group.name)
    if (group.name===current.group) summary.classList.add('active')
    box.append(summary,...entries)
    box.open=!!search || !!pkg || expanded.has(group.name)
    box.ontoggle=()=>{
      if (!search && !pkg && box.isConnected) {
        if (box.open) expanded.add(group.name)
        else expanded.delete(group.name)
      }
    }
    nav.append(box)
  }
  if (!nav.childElementCount) nav.append(node('p','No matching pages','empty'))
  nav.scrollTop=search?0:old
}
function heading(p) {
  $('heading').textContent=p.menu
  $('crumb').textContent=['OpenROS',p.group,p.tab!==p.menu?p.tab:''].filter((s,i,all)=>s && all.indexOf(s)===i).join('  /  ')
  document.title=pageName(p)+' · OpenROS'
  $('scope').replaceChildren()
  if (p.package) $('scope').append(node('span',p.package,'package'))
  if (!p.local && p.status) $('scope').append(node('span',p.status,'badge '+(p.unavailable?'off':p.status==='Configuration only'?'limited':'')))
  const tabs=$('tabs'), siblings=windows.get(p.window)||[]
  tabs.replaceChildren()
  tabs.hidden=siblings.length<2
  if (!tabs.hidden) {
    for (const sibling of siblings) {
      const a=linkTo(sibling,sibling.tab || sibling.menu)
      if (sibling.unavailable) a.title+=' · Unavailable'
      tabs.append(a)
    }
    const active=tabs.querySelector('[aria-current]')
    if (active) tabs.scrollLeft=active.offsetLeft-tabs.offsetLeft-16
  }
  const hint=$('hint')
  hint.textContent=p.hint || (p.unavailable?'This device does not provide this section.':
    p.status==='Configuration only'?'Settings can be saved. They do not change live packet processing.':'')
  hint.hidden=!hint.textContent
}
function notice(message='',ok=false) {
  $('notice').hidden = !message
  $('notice').textContent = message
  $('notice').className = ok ? 'success' : ''
}
function status(ok) {
  $('status').textContent = ok ? 'Updated '+new Date().toLocaleTimeString() : 'Update failed'
  $('status').className = ok ? 'live' : ''
}
function printable(value) {
  if (typeof value === 'string' && /^[\[{]/.test(value)) {
    try { value=JSON.parse(value) } catch {}
  }
  if (Array.isArray(value) && value.every(v=>typeof v==='string')) return value.join(', ')
  if (value && typeof value==='object') return JSON.stringify(value,(key,v)=>sensitive(key)?undefined:v,2)
  return String(value??'')
}
function details(row) {
  const dl=node('dl')
  for (const [key,value] of Object.entries(row)) {
    if (hidden(key)) continue
    const description=node('dd')
    description.textContent=['source','on-event','lease-script','on-up','on-down','script','contents'].includes(key)?String(value):printable(value)
    if (key==='contents') description.className='contents'
    dl.append(node('dt',label(key)),description)
  }
  return dl
}
function fileDownload(name,content) {
  const a=node('a')
  a.href=URL.createObjectURL(new Blob([content],{type:'text/plain;charset=utf-8'}))
  a.download=String(name || 'openros.txt').split(/[\\/]/).pop()
  a.click()
  setTimeout(()=>URL.revokeObjectURL(a.href),1000)
}

const actionLabel = action => action==='remove' && current?.path==='system/script/job'
  ? 'Cancel Job'
  : ({add:'Add',set:'Edit',remove:'Remove',run:'Run',copy:'Copy',view:'View',
      'reset-mac-address':'Reset MAC Address','reset-counters':'Reset Counters'})[action] || title(action)
const dangerous = action => ['remove','delete','reset','reset-mac-address','reset-counters','clear','disable','reboot','shutdown','uninstall','format','stop','restart','disconnect','release','commit','discard','provision','reoptimize','stage','enroll','withdraw','lock-manager','unlock-manager','onboard','resume','cancel','cleanup','update','pause','flush','flush-cache','activate','setup','wake-on-lan','send','deactivate','generate-id','pair','forget','upload','download','close-session','save-config-to','restore-config-from','restore-previous','copy-to','verify','clear-cache','reset-html','save','load','reset-all-counters','grant','revoke','accept-upload','discard-upload'].includes(action)
const globalCommands=new Map([['ip/dns/cache','flush-cache'],['iot/bluetooth/advertising-reports','clear'],
  ['certificate/crl','generate'],
  ['tool/ip-scan','refresh'],['tool/romon/discovery','refresh'],
  ['ppp/ppp-scanner','refresh'],
  ['interface/wifi/scan','refresh'],['interface/wifi/flat-snoop','refresh'],['caps-man/caps-scanner','refresh'],
  ['interface/wireless/scanner','refresh'],['interface/wireless/wireless-snooper','refresh'],
  ['interface/lte-cell-monitor','refresh'],['interface/lte-scanner','refresh'],['interface/lte/esim','refresh'],
  ['iot/lora/traffic','clear'],['iot/wiliot','clear'],['iot/wiliot/bluetooth-traffic','clear'],['iot/wiliot/mqtt-traffic','clear'],
  ['ip/proxy/access','reset-all-counters'],['ip/proxy/cache','reset-all-counters'],['ip/proxy/direct','reset-all-counters'],
  ['tool/apptraffic/applications','clear'],['tool/apptraffic/categories','clear']])
const customActions = p => p.actions.filter(k=>k!==globalCommands.get(p.path) && !['print','getall','add','set','remove','import-key','generate-key'].includes(k))
const remoteQoS = p => p.path.startsWith('interface/ethernet/switch/qos/') &&
  ['port','profile','tx-queue','tx-manager','maps','vlan-pcp-mapping','ip-dscp-mapping'].includes(p.path.split('/').pop())
const remoteHardware = (p,row) => p.path.startsWith('system/routerboard/peer/') ||
  p.path==='system/health/settings' && row?.source==='RouterOS peer' ||
  ['tool/mac-server','tool/mac-server/ping','tool/mac-server/mac-winbox','tool/romon','tool/romon/port','interface/wireless/nstreme-dual','ip/packing'].includes(p.path) ||
  ['system/routerboard/poe-settings','system/routerboard/reset-button','system/routerboard/mode-button','system/swos'].includes(p.path) ||
  p.path==='interface/ethernet/switch/l3hw-settings' || remoteQoS(p)
const directAP = 'interface/wifi/capsman/routeros/ap'
function apAction(row,action) {
  const phase=row.phase
  const stopped=yes(row.disabled), write=yes(row['allow-provision']), key=yes(row['allow-passphrase-transfer'])
  if (action==='discard') return stopped && !write && !key
  if (action==='enroll') return !stopped && ['idle','withdrawn'].includes(phase)
  if (action==='stage') return !stopped && write && key && ['registered','staged','provisioned'].includes(phase)
  if (action==='provision') return !stopped && write && key && phase==='staged'
  if (action==='withdraw') return !stopped && (phase==='registered' ||
    write && ['staging','staged','activating','provisioned','withdrawing'].includes(phase))
  return true
}
function rowActions(row) {
  if (current.local || (!current.single && !row['.id'])) return []
  const dynamic=(yes(row.dynamic) && current.path!=='ip/dhcp-client') || yes(row.preset)
  const disabled=yes(row.disabled)
  const support=current.path==='file' && row.type==='support'
  if (['ip/route','ipv6/route','ip/route/routes'].includes(current.path) && (row.status==='quick-set' || dynamic)) return []
  if (current.path==='system/package') {
    if (yes(row.required)) return has('verify')?['verify']:[]
    const choices=['verify']
    if (row.scheduled) choices.push('unschedule')
    if (yes(row.available)) {
      if (!yes(row.installed)) choices.push('install')
      else choices.push(disabled?'enable':'disable','uninstall')
    }
    return choices.filter(a=>has(a) && a!==row.scheduled)
  }
  if (['interface','interface/ethernet'].includes(current.path) && row.name==='lo') return []
  const actions=[]
  if (current.path==='interface/lte/esim' && !yes(row.editable)) return []
  if (current.path==='app/network' && row.status!=='stopped') return []
  const enrollment=current.path==='interface/wifi/capsman/routeros/cap'
  if (enrollment && row.onboarding==='observing') return has('cancel')?['cancel']:[]
  if (current.path==='iot/mqtt/subscriptions/data') return ['clear']
  if (current.path.startsWith('tool/apptraffic/') && has('clear')) return ['clear']
  if (current.path==='container' && !yes(row.managed)) {
    return row.state==='paused'?['enable']:row.state==='running'?['disable']:[]
  }
  const boardSettings=current.path==='system/routerboard/settings'
  const remoteBoard=remoteHardware(current,row)
  if (has('set') && !dynamic && !support && (!boardSettings || yes(row.writable)) &&
      (!remoteBoard || yes(row.editable)) &&
      (!current.path.startsWith('interface/ethernet/switch/devlink/') || yes(row.eligible))) actions.push('set')
  for (const action of customActions(current)) {
    if (['tool/sniffer','interface/wireless/wireless-sniffer-settings'].includes(current.path)) {
      const busy=['queued','analyzing'].includes(row.status)
      if ((action==='start' && (busy || !row['file-name'])) || (action==='stop' && !busy)) continue
    }
    if (current.path==='interface/lte/esim' && action==='provision') continue
    if (current.path==='tool/traffic-generator' && (action==='start' && yes(row.running) ||
        action==='stop' && !yes(row.running) || action==='clear' && yes(row.running))) continue
    if (current.path==='interface/lte/esim' && ((action==='activate' && yes(row.active)) || (action==='deactivate' && !yes(row.active)))) continue
    if (action==='disconnect' && ['interface/sstp-server','interface/pptp-server','interface/pppoe-server','interface/l2tp-server','interface/ovpn-server'].includes(current.path) && !yes(row.connected) && !yes(row.running)) continue
    if (current.path==='routing/bgp/session' && ((action==='stop' && yes(row.stopped)) || (action==='clear' && !yes(row.stopped)))) continue
    if (action==='generate' && current.path==='certificate/otp') continue
    if (action==='restore-previous' && current.path==='partition' && !yes(row.previous)) continue
    if (current.path==='ip/port-mapping' && action==='reset-counters' && !yes(row.running)) continue
    if (current.path==='certificate/crl' && action==='download' && !row.url) continue
    if (action==='send-email' && !yes(row.enabled)) continue
    if (action==='force-update' && !yes(row['ddns-enabled'])) continue
    if (['accept-upload','discard-upload'].includes(action) && !yes(row['upload-pending'])) continue
    if (current.path==='ip/cloud/back-to-home-file' && action==='get-contents') continue
    if (action==='cancel' && current.path==='system/reset-configuration/settings' && !yes(row.pending)) continue
    if (current.path==='system/reset-configuration/settings' && action==='verify' && !yes(row.pending)) continue
    if (current.path==='certificate/scep-request' && action==='grant' && row.status!=='pending') continue
    if (current.path==='system/figman/remote' && ['commit','discard'].includes(action) && !row.received) continue
    if (current.path==='system/cmr-client' && action==='pair' && !row.connection) continue
    if (current.path==='ip/kid-control' &&
        (action==='pause' && yes(row.paused) || action==='resume' && !yes(row.paused))) continue
    if (current.path==='ip/kid-control/device' && action==='reset-counters' && !['tracked','active'].includes(row.activity)) continue
    if (current.path==='ip/dns/adlist' && action==='pause' && disabled) continue
    if (current.path==='tool/wol' && action==='wake-on-lan' && !row['mac-address']) continue
    if (boardSettings && (!yes(row.configured) || (action==='commit' && !yes(row.writable)))) continue
    if (action==='reoptimize' && (disabled || row.role!=='ingress')) continue
    if (current.path===directAP && !apAction(row,action)) continue
    if (['lock-manager','unlock-manager'].includes(action) && (disabled || row.phase!=='requested' ||
        !yes(row['allow-enrollment']) || !yes(row['allow-manager-lock']) ||
        (action==='unlock-manager' && !yes(row['lock-owned'])) ||
        (action==='lock-manager')===yes(row['lock-to-caps-man']))) continue
    if (enrollment) {
      if (action==='cancel') continue
      if (['stage','enroll','withdraw','provision','onboard','resume'].includes(action) &&
          (disabled || !yes(row['allow-enrollment']))) continue
      const phases={
        onboard:['idle','withdrawn'],resume:['staging','staged','enrolling','requested'],
        stage:['idle','staging','staged','withdrawn'],enroll:['staged'],provision:['requested'],
        withdraw:['staging','staged','enrolling','requested','withdrawing']
      }
      if (phases[action] && !phases[action].includes(row.phase)) continue
    }
    if (action==='provision' && current.path==='interface/wifi/capsman/routeros/radio' && !yes(row.eligible)) continue
    if (action==='refresh' && disabled && !remoteBoard) continue
    if (action==='reset-counters' && remoteBoard && !yes(row.editable)) continue
    if (action==='reset' && row.configured!==undefined && !yes(row.configured)) continue
    if (action==='reset-counters' && current.path==='mpls/mangle' && !yes(row.active)) continue
    if (action==='provision' && disabled) continue
    if (action==='provision' && current.path==='interface/wifi/radio' && !row['remote-cap-identity']) continue
    if (dynamic && ['enable','disable'].includes(action)) continue
    if (action==='get-contents' && row.contents!==undefined) continue
    if (action==='make-static' && !dynamic) continue
    if (action==='enable' && !disabled && row.disabled!==undefined) continue
    if (action==='disable' && disabled) continue
    if (action==='run' && disabled) continue
    if (current.path==='container' || current.path==='app') {
      if (['setup','update'].includes(action) && ['running','paused'].includes(row.state)) continue
      if (action==='update' && !row['update-image']) continue
      if (action==='cleanup' && !['running','paused'].includes(row.state)) continue
      if (action==='start' && ['running','paused'].includes(row.state)) continue
      if (['stop','restart'].includes(action) && !['running','paused'].includes(row.state)) continue
      if (action==='disable' && row.state!=='running') continue
      if (action==='enable' && row.state!=='paused') continue
    }
    if (action==='connect' && yes(row.connected)) continue
    actions.push(action)
  }
  if (has('remove') && !dynamic && !current.single &&
      !(current.path==='interface/lte/esim' && yes(row.active)) &&
      (!enrollment || ['idle','withdrawn'].includes(row.phase))) actions.push('remove')
  return actions
}
function control(action,row) {
  return button(actionLabel(action),()=>openEditor(action,row),dangerous(action)?'danger':'')
}
function showSelection() {
  const bar=$('selection')
  if (!bar) return
  bar.hidden=!selected
  bar.replaceChildren()
  if (!selected) return
  bar.append(node('strong',selected.name || selected.address || selected.interface || selected['.id'] || 'Selection'))
  bar.append(control('view',selected))
  if (has('add') && selected.type!=='support') bar.append(control('copy',selected))
  for (const a of rowActions(selected)) bar.append(control(a,selected))
  bar.append(button('Clear selection',()=>{ selected=null; renderRows() }))
}
function table(columns,items,actions=false) {
  const scroll=node('div','','scroll'), grid=node('table')
  const header=grid.createTHead().insertRow()
  if (actions && !current.local) header.append(node('th','#'))
  for (const key of columns) {
    const th=node('th')
    if (actions) {
      if (order===key) th.setAttribute('aria-sort',ascending?'ascending':'descending')
      th.append(button(label(key)+(order===key?(ascending?' ↑':' ↓'):''),()=>{
        ascending=order===key?!ascending:true
        order=key
        offset=0
        renderRows()
      }))
    } else th.textContent=title(key)
    header.append(th)
  }
  if (actions) header.append(node('th','Actions','operations'))
  const body=grid.createTBody()
  items.forEach((row,index)=>{
    const tr=body.insertRow()
    if (actions && !current.local) {
      const pick=node('input')
      pick.type='checkbox'
      pick.checked=selected===row
      pick.setAttribute('aria-label','Select row '+(index+offset+1))
      tr.insertCell().append(pick)
      if (pick.checked) tr.classList.add('selected')
      tr.onclick=event=>{
        if (event.target.closest('button,a')) return
        selected=selected===row?null:row
        for (const box of body.querySelectorAll('input[type=checkbox]')) {
          box.checked=selected===row && box===pick
          box.closest('tr').classList.toggle('selected',box.checked)
        }
        showSelection()
      }
    }
    for (const key of columns) {
      const td=tr.insertCell()
      const value=printable(row[key]) || '—'
      td.title=value.slice(0,512)
      const boolean=current.index.get(key)?.type==='bool' || ['true','false','yes','no'].includes(value.toLowerCase())
      if ((boolean || ['running','disabled','state','status','dynamic','last-status'].includes(key)) && value!=='—') {
        const good=key==='disabled'?!yes(value):yes(value) || ['running','enabled','ok','up','bound','established','managed'].includes(value.toLowerCase())
        td.append(node('span',boolean?(yes(value)?'Yes':'No'):value,'badge'+(good?'':' off')))
      } else td.textContent=value.slice(0,512)
    }
    if (actions) {
      const td=tr.insertCell()
      td.className='operations'
      if (current.local==='catalog') td.append(linkTo(pages.get(row.path),'Open'))
      else {
        td.append(control('view',row))
        if (current.path==='system/sections/drafts' && pages.has(row.path)) {
          const target=pages.get(row.path)
          if (row.review && target.actions.includes('add') && target.actions.includes('disable') &&
              target.index.has('disabled') && !target.single) {
            td.append(button('Review copy',()=>{
              const values=JSON.parse(row.review)
              const draft=Object.create(null)
              for (const f of target.fields) {
                if (!f.ro && !f.secret && !f.actionOnly && Object.hasOwn(values,f.key)) draft[f.key]=values[f.key]
              }
              draftReview={path:row.path,record:row.record,values:{...draft,disabled:true}}
              location.hash=row.path
            }))
          } else td.append(linkTo(target,'Open section'))
        }
        const available=rowActions(row)
        for (const a of available) {
          if (['set','remove','move','run','make-static','get-contents','reset-alert','check-status'].includes(a)
              || current.path==='system/package' || available.length<=2) td.append(control(a,row))
        }
      }
    }
  })
  scroll.append(grid)
  return scroll
}
/* __GRAPH_VIEW__ */
/* __DUDE_VIEW__ */
function renderRows() {
  const q=$('filter').value.trim().toLowerCase()
  const field=$('filterField').value
  const found=rows.filter(row=>!q || (field?[field]:Object.keys(row)).some(k=>
    !hidden(k) && String(row[k]??'').toLowerCase().includes(q)))
  if (order) found.sort((a,b)=>String(a[order]??'').localeCompare(String(b[order]??''),undefined,{numeric:true})*(ascending?1:-1))
  if (offset>=found.length) offset=Math.floor(Math.max(found.length-1,0)/pageSize)*pageSize
  const slice=found.slice(offset,offset+pageSize)
  if (!slice.includes(selected)) selected=null
  const box=$('results'), pager=node('div','','count')
  const old=box.querySelector('.scroll')
  const left=old?.scrollLeft || 0, top=old?.scrollTop || 0
  box.replaceChildren(slice.length?table(columns,slice,true):
    node('div',q?'No matches for this filter.':'No entries in '+current.name+'.','empty'))
  const history=historyChart(found)
  if (history) box.prepend(history)
  const mapPanel=dudeMap(found)
  if (mapPanel) box.prepend(mapPanel)
  const scroll=box.querySelector('.scroll')
  if (scroll) { scroll.scrollLeft=left; scroll.scrollTop=top }
  pager.append(node('span',(found.length?offset+1:0)+'–'+(offset+slice.length)+' of '+found.length+(q?' matching':'')+' entries'))
  if (rows.length>25) {
    const size=node('select')
    size.setAttribute('aria-label','Rows per page')
    for (const count of [25,50,100,250]) size.add(new Option(count+' per page',String(count),false,count===pageSize))
    size.onchange=()=>{ pageSize=Number(size.value); offset=0; renderRows() }
    const back=button('Previous',()=>{ offset-=pageSize; renderRows() })
    const next=button('Next',()=>{ offset+=pageSize; renderRows() })
    back.disabled=!offset
    next.disabled=offset+pageSize>=found.length
    pager.append(size,back,next)
  }
  box.append(pager)
  showSelection()
}
function columnPicker(keys,defaults) {
  const picker=node('details','','picker')
  picker.append(node('summary','Columns'))
  const list=node('div')
  const inputs=[]
  for (const key of keys) {
    const item=node('label'), input=node('input')
    input.type='checkbox'
    input.value=key
    input.checked=columns.includes(key)
    input.onchange=()=>{
      if (input.checked) columns.push(key)
      else if (columns.length>1) columns=columns.filter(k=>k!==key)
      else { input.checked=true; return }
      preferences.set(current.path,columns.slice())
      renderRows()
    }
    inputs.push(input)
    item.append(input,label(key))
    list.append(item)
  }
  list.append(button('Restore defaults',()=>{
    columns=defaults.slice()
    preferences.delete(current.path)
    for (const input of inputs) input.checked=columns.includes(input.value)
    renderRows()
  }))
  picker.append(list)
  return picker
}

const samples = []
let previous
function traffic(canvas) {
  const w = canvas.width = canvas.clientWidth*2, h = canvas.height = 380
  const ctx = canvas.getContext('2d')
  const peak = Math.max(100,...samples.flat())
  ctx.font = '22px system-ui'
  ctx.fillStyle = '#63808a'
  ctx.strokeStyle = '#e2ebed'
  for (let i=0;i<=4;i++) {
    const y = 28 + i*74
    ctx.fillText(rate(peak*(4-i)/4),24,y+6)
    ctx.beginPath()
    ctx.moveTo(168,y)
    ctx.lineTo(w-34,y)
    ctx.stroke()
  }
  ctx.fillText('1 min ago',168,364)
  ctx.fillText('Now',w-83,364)
  for (let c=0;c<2;c++) {
    ctx.beginPath()
    ctx.lineWidth = 4
    ctx.strokeStyle = c ? '#496ac4' : '#08765e'
    samples.forEach((pair,i)=>ctx.lineTo(w-34+(i-samples.length+1)*(w-202)/20,324-pair[c]/peak*296-c*4))
    ctx.stroke()
  }
}
function rate(value) {
  const i = value>=1e9?3:value>=1e6?2:value>=1e3?1:0
  return (value/1000**i).toFixed(i?1:0)+' '+['b/s','Kb/s','Mb/s','Gb/s'][i]
}
function bytes(v) { return (v/1048576).toFixed(1)+' MiB' }
function uptime(t) {
  return (t>=86400 ? Math.floor(t/86400)+'d ':'')+new Date(t*1000).toISOString().slice(11,19)
}
async function overview(token) {
  const box = $('content'), cards = node('div','','cards')
  const metrics = ['CPU load','Memory used','Uptime','Connections'].map(label=>{
    const card = node('div',label,'card'), number = node('strong','—')
    card.append(number)
    cards.append(card)
    return number
  })
  const chart = panel(), head = node('div','','metric'), legend = node('div','','legend')
  const rx = node('strong','Receiving','rx'), tx = node('strong','Sending','tx')
  legend.append(rx,tx)
  head.append(node('h2','Traffic · all interfaces except loopback'),legend)
  const canvas = node('canvas')
  chart.append(head,canvas)
  const links = panel('Interface counters'), tableBox = node('div')
  links.append(tableBox)
  box.replaceChildren(cards,chart,links)
  async function poll() {
    if (generation!==token) return
    try {
      const data = await request('/api/monitor')
      if (generation!==token) return
      const dt = previous ? data.time-previous.time : 0
      if (dt>9 || dt<=0) samples.length=0
      let down=0, up=0
      const items = data.links.map(link=>{
        const old = previous?.links.find(r=>r.name===link.name)
        const speed = k=>old && dt>0 ? Math.max(0,(link[k]-old[k])*8/dt) : 0
        if (link.name!=='lo') { down+=speed('rx'); up+=speed('tx') }
        return {...link,received:bytes(link.rx),sent:bytes(link.tx),rx:old?rate(speed('rx')):'—',tx:old?rate(speed('tx')):'—'}
      })
      samples.push([down,up])
      if (samples.length>21) samples.shift()
      metrics[0].textContent = data.cpu+'%'
      metrics[1].textContent = Math.round(100*(1-data.memory.MemAvailable/data.memory.MemTotal))+'%'
      metrics[2].textContent = uptime(data.uptime)
      metrics[3].textContent = data.conntrack
      rx.textContent = previous ? '↓ '+rate(down) : '↓ Sampling'
      tx.textContent = previous ? '↑ '+rate(up) : '↑ Sampling'
      previous = data
      traffic(canvas)
      tableBox.replaceChildren(table(['name','rx','tx','received','sent','errors','drops'],items))
      status(true)
      notice()
    } catch (err) {
      if (generation===token) { status(false); notice(err.message) }
    }
    if (generation===token) timer=setTimeout(poll,3000)
  }
  await poll()
}

const placeholders = {
  'address':'192.0.2.1/24', 'ranges':'192.0.2.10-192.0.2.100', 'servers':'192.0.2.53,192.0.2.54',
  'allowed-address':'192.0.2.8/32', 'persistent-keepalive':'0', endpoint:'host:51820', 'listen-port':'13231',
  'lease-time':'12h', 'mac-address':'02:00:00:00:00:01', 'on-event':'Script name or source',
  'source':':put [/system identity get name]', 'start-date':'YYYY-MM-DD', 'start-time':'HH:MM:SS or startup',
  interval:'1h', days:'mon,tue,wed,thu,fri', policy:'read,write,test,policy', 'dst-address':'0.0.0.0/0',
  'protocol':'tcp', 'connection-state':'established,related', interface:'eth0'
}
function addSuggestions(el,f,cache) {
  const ref=typeof f.reference==='string'?{path:f.reference}:f.reference
  if (!ref || !pages.has(ref.path) || pages.get(ref.path).unavailable) return
  const attr=ref.key || ref.field || 'name'
  if (sensitive(attr)) return
  const url='/rest/'+ref.path+'?.proplist='+encodeURIComponent(attr)
  const list=node('datalist')
  list.id='suggestions-'+$('fields').childElementCount
  el.setAttribute('list',list.id)
  el.after(list)
  // A free-text field stays usable if there are no reference rows yet.
  el.addEventListener('focus',async()=>{
    try {
      if (!cache.has(url)) cache.set(url,request(url))
      const data=await cache.get(url)
      if (!list.isConnected || !Array.isArray(data)) return
      const values=new Set(data.map(row=>row[attr]).filter(Boolean))
      for (const value of [...values].slice(0,500)) list.append(new Option(value,value))
    } catch { /* references are optional */ }
  },{once:true})
}
function fileInput(el) {
  const picker=node('input')
  picker.type='file'
  picker.setAttribute('aria-label','Load text from this computer')
  picker.onchange=async()=>{
    const file=picker.files[0]
    if (!file) return
    try {
      if (file.size>32768) throw Error('Select a text file up to 32 KiB.')
      const text=new TextDecoder('utf-8',{fatal:true}).decode(await file.arrayBuffer())
      if (text.includes('\0')) throw Error('Binary content is unavailable in this editor.')
      el.value=text
      const name=$('fields').querySelector('[name="name"]')
      if (name && !name.value) name.value=file.name
      $('problem').hidden=true
    } catch (error) { showProblem(error.message) }
  }
  return picker
}
function valuesFor(f) {
  if (f.choices.length) return f.choices
  if ((current.path==='quick-set' || current.path.startsWith('quick-set/')) && f.key==='wan-mode') return ['existing','dhcp','static']
  if (f.type==='bool') return ['false','true']
  if (current.path==='ip/firewall/nat') {
    if (f.key==='chain') return ['srcnat','dstnat']
    if (f.key==='action') return ['masquerade','src-nat','dst-nat','redirect','accept']
  }
  if (current.path==='ip/firewall/filter') {
    if (f.key==='chain') return ['input','forward','output']
    if (f.key==='action') return ['accept','drop','reject']
  }
  return []
}
function inputField(f,row,mode,cache) {
  const key=f.key, choices=valuesFor(f)
  const policy=key==='policy' && ['system/script','system/scheduler'].includes(current.path)
  const multi=!f.secret && (f.type==='multilinestring' || ['source','on-event','contents','on-alert'].includes(key))
  const el=node(choices.length && !f.secret?'select':multi?'textarea':'input')
  el.name=key
  el.required=!!f.required && mode!=='set'
  const holder=node('label',f.label+(el.required?' *':''))
  if (multi) { el.spellcheck=false; holder.className='wide' }
  if (current.path==='ip/ipsec/key' && key==='public-key' && mode==='add') {
    const picker=node('input')
    picker.type='file'
    picker.accept='.pem,.pub'
    picker.onchange=async ()=>{
      const file=picker.files[0]
      el.value=''
      el.setCustomValidity(file?'Reading public key…':'')
      if (!file) return
      try {
        if (file.size>512) throw Error('Choose one P-256 public PEM file up to 512 bytes.')
        const value=(await file.text()).trim()
        if (picker.files[0]!==file) return
        if (!/^-----BEGIN PUBLIC KEY-----\s+[a-zA-Z0-9+/=\s]+\s+-----END PUBLIC KEY-----$/.test(value))
          throw Error('Choose a public PEM file. Never submit a private key.')
        el.value=value
        el.setCustomValidity('')
      } catch(error) {
        if (picker.files[0]!==file) return
        el.setCustomValidity(error.message)
        showProblem(error.message)
      }
    }
    el.addEventListener('input',()=>{picker.value=''; el.setCustomValidity('')})
    holder.append(picker,node('small','Choose or paste a peer public key. Leave blank to generate a new local key pair.'))
  }
  if (f.secret) {
    el.type='password'
    el.autocomplete='new-password'
    el.spellcheck=false
    if (location.protocol!=='https:') {
      el.disabled=true
      holder.append(node('small','Use HTTPS to enter credentials.'))
    }
      if (key==='encrypted-key' && current.path==='user/ssh-keys/private' && !el.disabled) {
        const picker=node('input')
        picker.type='file'
        picker.onchange=async ()=>{
          el.value=''
          const file=picker.files[0]
          if (!file) return
          try {
            if (file.size>16384) throw Error('Choose an encrypted OpenSSH key up to 16 KiB.')
            const value=await file.text()
            if (picker.files[0]!==file) return
            const block=value.trim().match(/^-----BEGIN OPENSSH PRIVATE KEY-----\s+([a-zA-Z0-9+/=\s]+)\s+-----END OPENSSH PRIVATE KEY-----$/)
            if (!block) throw Error('Select a passphrase-protected OpenSSH identity file.')
            const encoded=block[1].replace(/\s+/g,'')
            const raw=atob(encoded)
            if (!['aes256-ctr','aes256-gcm@openssh.com'].some(cipher=>
              raw.startsWith('openssh-key-v1\x00\x00\x00\x00'+String.fromCharCode(cipher.length)+cipher+'\x00\x00\x00\x06bcrypt')))
              throw Error('Choose a bcrypt-encrypted OpenSSH key with AES-256 CTR or GCM.')
            el.value=encoded
          } catch (error) { picker.value=''; showProblem(error.message) }
        }
        holder.append(picker,node('small','Public metadata is extracted from the encrypted file. Never enter the passphrase here.'))
      }
  } else if (choices.length) {
    const keep=mode==='set' && current.path==='interface' && key==='disabled'
    el.add(new Option(keep?'Keep current state':f.required?'Choose a value':'Default',''))
    for (const value of choices) el.add(new Option(value==='false'?'No':value==='true'?'Yes':value,value))
  } else if (f.type==='number' || ['mtu','listen-port','persistent-keepalive','vlan-id'].includes(key)) {
    el.type='number'
    if (f.min!=null) el.min=f.min
    if (f.max!=null) el.max=f.max
    if (key==='mtu') { el.min=68; el.max=65535 }
    if (key==='vlan-id') {
      el.min=current.path.startsWith('quick-set/') || current.path.startsWith('interface/wifi') ? 0 : 1
      el.max=4094
    }
    if (key==='listen-port' || key==='persistent-keepalive') { el.min=0; el.max=65535 }
  }
  el.placeholder=f.placeholder || placeholders[key] || ''
  if (key==='address' && current.path.endsWith('/lease')) el.placeholder='192.0.2.15'
  if (key==='address' && current.path.endsWith('/network')) el.placeholder='192.0.2.0/24'
  if (key==='address' && current.path==='interface/ovpn-server') el.placeholder='dynamic or a fixed client address'
  if (key==='capture-interface') el.placeholder='all or 0/1'
  if (current.path.startsWith('ipv6/')) el.placeholder=({'address':'2001:db8::1/64','gateway':'2001:db8::2','dst-address':'::/0'})[key] || el.placeholder
  if (!f.secret) {
    let value=Object.hasOwn(row,key)?row[key]:f.default
    if (policy) {
      el.required=true
      if (value==null) value='read'
    }
    if (value==null && key==='disabled' && current.path==='system/scheduler') value='true'
    if (value!=null) {
      if (!multi && (key==='servers' || Array.isArray(value))) value=printable(value).replaceAll(', ',',')
      if (choices.length && !choices.includes(String(value))) {
        if (f.type==='bool') value=choices.find(v=>yes(v)===yes(value))
        else el.add(new Option(value,value))
      }
      el.value=value ?? ''
    }
  } else if (mode==='set') el.placeholder='Leave blank to keep the current value'
  holder.append(el)
  if (policy) holder.append(node('small','Include read. Grant write, policy or test only as needed. Separate permissions with commas.'))
  if (f.hint) holder.append(node('small',f.hint))
  if (key==='contents') holder.append(node('small','UTF-8 text, up to 32 KiB. Save a rename separately from content changes.'))
  if (!f.secret && !choices.length && !multi) addSuggestions(el,f,cache)
  if (['contents','pem'].includes(key) && multi) holder.append(fileInput(el))
  return holder
}
function showProblem(message) {
  $('problem').hidden=false
  $('problem').textContent=message
}
function closeEditor() {
  if (!saving) $('editor').close()
}
function editFields(p,fields,row,action) {
  const cache=new Map()
  const boardEdit=action==='set' && remoteHardware(p,row)
  const ruleKeys=boardEdit && p.path==='system/routerboard/peer/switch-rule' ? String(row.writable||'').split(',') : null
  const writable=p.fields.filter(f=>!f.ro && !(p.path==='ip/firewall/service-port' && row.name!=='sip' && f.key.startsWith('sip-')) &&
    (!ruleKeys || ruleKeys.includes(f.key)) && (!boardEdit || Object.hasOwn(row,f.key)) && (['publish','send'].includes(action) || action==='provision' && p.path==='interface/lte/esim'
    ? f.actionOnly===action && f.key!=='broker'
    : !f.actionOnly && !(action==='set' && f.addOnly) && !(action!=='set' && f.editOnly)))
  fields.className=writable.length>7?'two-column':''
  const remaining=new Map(writable.map(f=>[f.key,f]))
  for (const [name,keys] of Object.entries(p.panes)) {
    if (!Array.isArray(keys)) continue
    const visible=keys.filter(k=>remaining.has(k))
    if (!visible.length) continue
    fields.append(node('h3',name,'pane wide'))
    for (const key of visible) {
      fields.append(inputField(remaining.get(key),row,action,cache))
      remaining.delete(key)
    }
  }
  if (remaining.size && fields.childElementCount) fields.append(node('h3','Other settings','pane wide'))
  for (const f of remaining.values()) fields.append(inputField(f,row,action,cache))
  if (!writable.length) {
    fields.append(node('p','No editable fields are available.'))
    $('submit').disabled=true
  }
}
function showOutput(out) {
  if (out==null || (typeof out==='object' && !Object.keys(out).length)) return
  const value=out.output ?? out.ret ?? out
  if (value==='') return
  const text=typeof value==='string'?value:printable(value)
  const output=panel('Result')
  output.classList.add('result')
  output.append(button('Dismiss',()=>output.remove()),node('pre',text))
  $('content').prepend(output)
}
async function applyAction(p,action,row,attrs) {
  const path=route(p)
  if (action==='add' || action==='copy') return request(path,'PUT',attrs)
  if (action==='provision' && p.path==='interface/lte/esim') return request(path+'/provision','POST',attrs)
  if (action===globalCommands.get(p.path)) {
    const single=action==='clear' && p.path.startsWith('tool/apptraffic/') && row['.id']
    return request(path+'/'+action,'POST',single?{'.id':row['.id']}:attrs)
  }
  if (action==='clear' && p.path==='iot/mqtt/subscriptions/data') return request(path+'/clear','POST',{})
  if (!p.single && !row['.id']) throw Error('Select an existing item.')
  const ref=p.single?'':'/'+encodeURIComponent(row['.id'])
  if (action==='remove') return request(path+ref,'DELETE')
  if (action==='set') return request(path+ref,'PATCH',attrs)
  if (p.path==='ip/cloud/back-to-home-file' && ['get-contents','accept-upload','discard-upload'].includes(action)) {
    return request(path+'/'+action,'POST',{'.id':row['.id'],'expected-sha256':row['upload-sha256']})
  }
  return request(path+'/'+action,'POST',p.single?attrs:{...attrs,'.id':row['.id']})
}
function moveField(row) {
  const holder=node('label','Place before')
  const select=node('select')
  select.name='destination'
  select.required=true
  select.add(new Option('Select a destination',''))
  // The original snapshot is independent of the table's sort, filter and page.
  // Send persistent IDs so a concurrent insertion cannot retarget a move.
  for (const candidate of rows) {
    const id=candidate['.id']
    if (!id || id===row['.id']) continue
    const summary=[candidate.numbers,id,candidate.chain,candidate.action,candidate.comment]
      .filter(value=>value!=null && value!=='').join(' · ')
    select.add(new Option(summary,id))
  }
  select.add(new Option('End of list','end'))
  holder.append(select,node('small','Choose a rule in the saved order. Changes take effect immediately.'))
  return holder
}
async function openEditor(action,row={},review=null) {
  const form=$('record'), fields=$('fields'), submit=$('submit'), p=current
  const sheet=$('editor'), extra=$('rowActions')
  if (p.path==='file' && has('get-contents') && row.contents===undefined && ['get-contents','set','copy'].includes(action)) {
    const started=generation
    try {
      const data=await applyAction(p,'get-contents',row,{})
      if (generation!==started) return
      if (typeof data.contents!=='string') throw Error('The router returned no file text.')
      row={...row,contents:data.contents}
      if (action==='get-contents') action='view'
    } catch (error) {
      if (generation===started) {
        if (sheet.open) showProblem(error.message)
        else notice(error.message)
      }
      return
    }
  }
  const read=action==='view', editing=['add','copy','set','publish','send'].includes(action) ||
    (action==='provision' && p.path==='interface/lte/esim')
  const moving=action==='move' && p.actions.includes('move')
  const label=actionLabel(action)
  $('editorTitle').textContent=label+' · '+p.name
  $('problem').hidden=true
  $('cancel').textContent=read?'Done':'Cancel'
  submit.hidden=read
  submit.disabled=false
  const diagnostic=action==='set' && ['ppp/pppoe-scan','tool/ping','tool/traceroute','tool/wol','interface/mesh/mesh-traceroute',
    'tool/romon/ping','tool/flood-ping',
    'tool/bandwidth-test','tool/ping-speed','tool/speed-test','disk/format-drive','disk/check-file-system','disk/repair-file-system','disk/copy'].includes(p.path)
  submit.textContent=diagnostic?'Run':action==='set'?'Save changes':action==='copy'?'Add copy':label
  submit.className='primary'+(dangerous(action)?' danger':'')
  fields.replaceChildren()
  extra.replaceChildren()
  fields.className=''
  if (!editing) {
    if (moving) fields.append(moveField(row))
    else if (p.path==='certificate/crl' && ['generate','verify','revoke'].includes(action)) {
      const keys={generate:['certificate','days-valid'],verify:['serial-number'],revoke:['serial-number','reason']}[action]
      const text={generate:'Select a local issuing CA and a validity of 1–30 days.',verify:'Enter a hex serial number to check its revocation status, or leave blank to verify the list.',revoke:'Revocation is permanent. Verify the issuer and enter the certificate serial in hex.'}
      fields.append(node('p',text[action]))
      const cache=new Map()
      for (const key of keys) {
        const f=p.index.get(key)
        if (f) fields.append(inputField({...f,required:key==='certificate' || (key==='serial-number' && action==='revoke')},{},action,cache))
      }
    }
    else if (action==='preview' && p.path==='system/reset-configuration/settings') {
      fields.append(node('p','Select the settings to keep. Review the returned confirmation code before staging with the same choices.'))
      for (const key of ['keep-network','keep-certificates']) fields.append(inputField(p.index.get(key),{},action,new Map()))
    }
    else if (action==='copy-to' && ['partition','system/figman/store'].includes(p.path)) {
      fields.append(node('p',p.path==='partition'?'Copy '+row.name+' into a new configuration slot. Choose a new slot name.':'Copy the selected FigMan store. Enter a destination store name.'))
      fields.append(inputField({...p.index.get('destination'),required:true},{},action,new Map()))
    }
    else if (['restore-previous','activate'].includes(action) && p.path==='partition') {
      fields.append(node('p','Stage the '+(action==='activate'?'current':'previous')+' generation of '+row.name+' for next boot? Network access and account credentials may change.'))
    }
    else if (['verify','download','upload'].includes(action) && p.path==='file/cloud-backup') {
      const description={verify:'Verify the sealed backup from ',download:'Download the sealed backup from ',upload:'Send the sealed backup to '}
      fields.append(node('p',description[action]+row.connection+'? The optional backup password is used locally and is never sent to the peer.'))
      if (p.index.has('secret-download-key')) fields.append(inputField(p.index.get('secret-download-key'),{},action,new Map()))
    }
    else if (p.path==='ip/cloud/back-to-home-file' && ['accept-upload','discard-upload'].includes(action)) {
      fields.append(node('p',action==='accept-upload'?'Save this upload as a new private file?':'Discard this pending upload?'),
        node('p',row.user+' · '+row['upload-size']+' bytes'),node('code',row['upload-sha256']))
      if (action==='accept-upload') {
        const preview=node('textarea')
        preview.readOnly=true
        preview.rows=10
        preview.spellcheck=false
        preview.setAttribute('aria-label','Untrusted upload preview')
        preview.value='Loading the pending text…'
        fields.append(node('small','Text supplied by the VPN peer. Treat it as untrusted data.'),preview)
        submit.disabled=true
        applyAction(p,'get-contents',row,{}).then(response=>{
          if (!fields.contains(preview) || current!==p) return
          if (response.sha256!==row['upload-sha256'] || typeof response.contents!=='string') throw Error('The pending file changed.')
          preview.value=response.contents
          submit.disabled=false
        }).catch(error=>{
          if (!fields.contains(preview) || current!==p) return
          preview.value=''
          showProblem(error.message)
        })
      }
    }
    else if (action==='save-config-to') fields.append(node('p','Save current settings to '+row.name+'? Only one previous generation will be kept.'))
    else if (action==='restore-config-from') fields.append(node('p','Stage '+row.name+' for the next boot? This replaces managed settings, certificates and accounts. A recovery snapshot is created first.'))
    else if (action==='generate-id') {
      fields.append(node('p','Generate a new TLS identity? Any previous local identity will be replaced. The other router will need to trust the new public certificate.'))
      if (p.path==='system/figman/generate-id') fields.append(inputField(p.index.get('days-valid'),{},action,new Map()))
    }
    else if (action==='upload') fields.append(node('p','Send the encrypted snapshot '+row.name+'.backup to '+row.connection+'? This does not send your passphrase.'))
    else if (action==='download' && p.path==='certificate/crl') fields.append(node('p','Fetch a signed revocation list for '+row.certificate+' from the saved HTTPS source?'))
    else if (action==='flush' && p.path==='certificate/crl') fields.append(node('p','Clear the local list for '+row.certificate+'? Its URL and version history are retained.'))
    else if (action==='download') fields.append(node('p','Download a new copy of '+row.name+'? Verify it with your backup password before any restore.'))
    else if (action==='commit' && p.path==='system/figman/remote') fields.append(node('p','Replace the contents of '+row.store+' with the reviewed peer data? Other peers with permission to read this store may see the changes.'))
    else if (action==='send-email') {
      fields.append(node('p','Send a plain-text message to '+row.to+'. Leave both fields blank to send a delivery check.'))
      for (const key of ['subject','body']) fields.append(inputField(p.index.get(key),{},action,new Map()))
    }
    else if (action==='enable' && p.path==='interface/lte') {
      fields.append(node('p','Starting a session can incur charges, publish carrier DNS and add a default route. Select Yes to accept the data charges. Leave roaming blank unless you also accept roaming charges.'))
      const cache=new Map()
      fields.append(inputField({...p.index.get('accept-charges'),required:true},{},action,cache))
      fields.append(inputField(p.index.get('accept-roaming-charges'),{},action,cache))
    }
    else if (action==='wake-on-lan') fields.append(node('p','Send another wake frame to '+row['mac-address']+' on '+row.interface+'?'))
    else if (action==='cleanup' && p.path==='app') fields.append(node('p','Stop this app and discard temporary app data?'))
    else if ((action==='save' || action==='load') && p.path==='user-manager/database') {
      fields.append(node('p',action==='save'?'Save a local encrypted subscriber policy snapshot. Select Overwrite only to replace an existing snapshot.':'Loading replaces subscriber policies. Stop User Manager, close active sessions and select Overwrite to confirm. Accounting history is retained.'))
      fields.append(node('p','Available snapshots · '+(row.snapshots || 'None')))
      const cache=new Map()
      fields.append(inputField({...p.index.get('name'),required:true},{},action,cache))
      fields.append(inputField(p.index.get('overwrite'),{overwrite:false},action,cache))
    }
    else if (action==='reset-html' && p.path==='ip/proxy') fields.append(node('p','Restore the standard cache error page and remove its custom contact address?'))
    else if (action==='cleanup' && p.path==='user-manager/database') fields.append(node('p','Remove closed sessions from the accounting database? Aggregated usage will be retained.'))
    else if (action==='grant' && p.path==='certificate/scep-request') {
      fields.append(node('p','Compare the client public key fingerprint independently before allowing this enrollment request to reach the CA.'))
      fields.append(node('code',row['public-key-sha256'],'wide'))
    }
    else if (action==='update' && p.path==='app') fields.append(node('p','Use the approved local image '+row['update-image']+' on the next start?'))
    else if (action==='pause' && p.path==='ip/kid-control') fields.append(node('p','Block routed traffic from devices assigned to this profile until resumed?'))
    else if (action==='flush-cache') fields.append(node('p','Clear cached local DNS responses? Static entries are preserved.'))
    else if (action==='commit' && p.path==='system/routerboard/settings') fields.append(node('p','Write these pending settings to RouterBOOT flash? Keep the board powered throughout the write.'))
    else if (action==='discard' && p.path==='system/routerboard/settings') fields.append(node('p','Discard all pending local boot preferences?'))
    else if (action==='reoptimize' && yes(row['make-before-break'])) {
      fields.append(node('p','Keep the working reservation while requesting another path. Secondary paths return to the primary after the retry interval.'))
      const target=node('label','Requested path')
      const select=node('select')
      select.name='primary-path'
      for (const name of [row['primary-path'],...String(row['secondary-paths']||'').split(',')]) {
        if (name?.trim()) select.add(new Option(name.trim(),name.trim()))
      }
      target.append(select)
      fields.append(target)
    }
    else if (action==='reoptimize') fields.append(node('p','Release this reservation and signal the primary path again? Traffic may be interrupted.'))
    else if (action==='lock-manager') fields.append(node('p','Lock this CAP to its current manager '+row.controller+
      '? Replacing the manager may require direct wired access to the CAP.'))
    else if (action==='unlock-manager') fields.append(node('p','Release the manager lock created by this enrollment on '+row.identity+'? The configured manager name restrictions remain.'))
    else if (p.path==='interface/wifi/capsman/routeros/cap' && ['onboard','resume'].includes(action)) {
      fields.append(node('p',(action==='onboard'?'Start':'Resume')+' enrollment for radio '+row['radio-mac']+
        ' on '+row.identity+' through RouterOS controller '+row.controller+'? This can change the provisioning rule and the access point.'))
      fields.append(node('p','Keep wired management connected. Follow Step and Next Action for the controller join result.'))
    }
    else if (p.path==='interface/wifi/capsman/routeros/cap' && action==='cancel') fields.append(node('p',
      'Stop watching this enrollment? Changes already made to the controller and access point will remain.'))
    else if (p.path===directAP && action==='discard') fields.append(node('p','Forget this AP locally? OpenROS will lose its enrollment and recovery information. This leaves all settings on the remote AP in place.'))
    else if (p.path===directAP && ['stage','enroll','withdraw','provision'].includes(action)) {
      const effect={stage:'Stage the selected wireless profile on',enroll:'Register',
        withdraw:'Withdraw the OpenROS assignment for',provision:'Activate the managed profile on'}
      fields.append(node('p',effect[action]+' '+row.identity+' ('+row['radio-mac']+') over HTTPS? Changes can interrupt clients.'))
      if (action==='stage' && yes(row['allow-passphrase-transfer'])) {
        fields.append(node('p','This profile permits transfer of the wireless passphrase to the selected access point.'))
      }
    }
    else if (p.path==='interface/wifi/capsman/routeros/cap' && ['stage','enroll','withdraw','provision'].includes(action)) {
      const effect={stage:'Stage a provisioning rule for',enroll:'Enable CAP management for',
        withdraw:'Withdraw management for',provision:'Reprovision'}
      fields.append(node('p',effect[action]+' '+row['radio-mac']+' on '+row.identity+' using '+row.controller+
        '? This can change remote wireless settings and interrupt service.'))
    }
    else if (action==='provision' && p.path==='interface/wifi/capsman/routeros/radio') fields.append(node('p','Ask '+row.controller+' to reprovision radio '+row['radio-mac']+'? This can recreate its interface and disconnect clients.'))
    else if (action==='remove' && p.path==='system/script/job') fields.append(node('p','Request cancellation of this job? A running operation may finish before the job stops.'))
    else if (action==='reset-mac-address') fields.append(node('p','Restore the permanent MAC address? Your connection to this port may drop.'))
    else if (action==='reset-counters') fields.append(node('p','Start counting from the current readings? This resets the OpenROS display for this item.'))
    else if (action==='provision') fields.append(node('p','Ask the OpenROS CAP to reapply its assignment on the next poll? Connected clients may lose service.'))
    else if (action==='clear' && p.path==='iot/mqtt/subscriptions/data') fields.append(node('p','Clear the entire MQTT message history for all brokers?'))
    else if (action==='clear' && p.path.startsWith('tool/apptraffic/')) fields.append(node('p',row['.id']?'Clear all intervals for '+(row.application || row.category)+'?':'Clear aggregate traffic totals and every history interval for all applications?'))
    else if (action==='clear' && p.path==='iot/bluetooth/advertising-reports') fields.append(node('p','Clear the recent Bluetooth reports for all selected adapters?'))
    else if (!read) fields.append(node('p',action==='remove'?'Remove this entry from the router?':
      action==='run'?'Run this job now?':label+' · Confirm this action on '+p.name+'.'))
    if (!read && p.path==='system/package' && action==='verify') fields.append(node('p','Compare the installed provider files and programs with the image manifest.'))
    if (!read && p.path==='system/package' && action!=='verify') fields.append(node('p',action==='unschedule'?
      'Cancel the pending change.':'This change takes effect after reboot.'))
    if (Object.keys(row).length) fields.append(details(row))
    if (read) {
      for (const a of rowActions(row)) extra.append(control(a,row))
      if (has('add') && !p.single && row.type!=='support') extra.append(control('copy',row))
      if (!hidden('contents') && typeof row.contents==='string') {
        extra.append(button('Download text',()=>fileDownload(row.name,row.contents)))
      }
    }
  } else {
    if (p.path==='tool/wol') fields.append(node('p','Run sends one wake frame. Leave the interface blank only when one local neighbor device matches the MAC address.','wide'))
    if (p.path==='system/reset-configuration/settings') {
      fields.append(node('p','This stages a reset at next boot. Keep console access. Use Preview for a confirmation code matching your choices. With both retention options off, type '+row['required-confirmation']+'.','wide'))
      submit.textContent='Stage reset'
      submit.className='primary danger'
    }
    if (p.path==='disk/format-drive' || p.path==='disk/check-file-system' || p.path==='disk/repair-file-system' || p.path==='disk/copy') {
      fields.append(node('p',p.hint,'wide'))
      submit.textContent='Run'
    }
    if (p.path==='ip/cloud') fields.append(node('p','Direct VPN access requires a reachable endpoint and an explicit UDP firewall policy. Enabling DDNS publishes the chosen WAN address to your DNS server.','wide'))
    if (p.path==='ip/cloud/back-to-home-file') fields.append(node('p','The selected VPN peer can read this file and future edits. Uploads require read-write on the peer. Review the pending digest before accepting a new private text file within one hour.','wide'))
    if (['ip/upnp','ip/nat-pmp'].includes(p.path)) fields.append(node('p','Only enable this on a trusted private LAN. Clients on this network can request inbound port forwards without a password. Changing protocols drops dynamic mappings.','wide'))
    if (p.path==='quick-set' || p.path.startsWith('quick-set/')) {
      fields.append(node('p','Changes to LAN ports, the gateway or firewall can disconnect this session. Keep independent management access. To remove a running preset, change only Enabled to No.','wide'))
      if (p.path.startsWith('quick-set/lte')) fields.append(node('p','A mobile session may incur charges and change the default route. Select Yes for Accept Charges each time you connect or reconnect.','wide'))
    }
    if (p.path==='interface/lte') fields.append(node('p','Save modem policy while disconnected. Connect in a separate operation with explicit consent for carrier charges.','wide'))
    if (['ip/route','ip/route/routes','ipv6/route'].includes(p.path)) fields.append(node('p','Enter either Distance or Metric. They share the Linux route priority. Clear Gateway, Interface and Pref. Source for a blackhole route.','wide'))
    if (action==='set' && remoteHardware(p,row)) {
      fields.append(node('p','Saving sends these changes to physical board '+row.board+' ('+row['serial-number']+'). Refresh the board after editing.','wide'))
      if (p.path.startsWith('tool/mac-server') || p.path.startsWith('tool/romon')) {
        fields.append(node('p','This changes physical management access. Check the remote interface list and keep independent access to the board.','wide'))
      } else if (remoteQoS(p)) {
        fields.append(node('p','Editing shared QoS settings can affect every port using that profile or queue.','wide'))
      } else if (p.path.endsWith('/port-isolation') || p.path.endsWith('/switch-port')) {
        fields.append(node('p','Changes to isolation or VLAN handling can disconnect this port. Mirroring sends a traffic copy to the authorized monitor port. Keep independent management access.','wide'))
      } else if (p.path.includes('switch') || p.path.endsWith('/l3hw-settings')) {
        fields.append(node('p','Changing offload can affect forwarding and firewall processing. Confirm that management access will remain available.','wide'))
      }
    }
    if (action==='set' && (p.path.startsWith('interface/ethernet/switch/devlink/') ||
        ['interface/ethernet/switch/qos/settings','interface/ethernet/switch/port/port-leakage'].includes(p.path))) {
      fields.append(node('p','These settings affect local hardware until reset. To confirm this device, paste the following identity into Pin and select Apply.','wide'))
      fields.append(node('code',row.identity,'wide'))
    }
    if (action==='set' && p.path==='system/routerboard/settings') submit.textContent='Stage changes'
    if (action==='publish') fields.append(node('p','Send one MQTT message via '+row.name+'. Retained messages can remain on the broker.','wide'))
    if (action==='send' && p.path==='tool/sms') {
      submit.textContent='Send SMS'
      fields.append(node('p','Send one SMS from the selected modem. Carrier charges may apply. Confirm the recipient before sending.','wide'))
    }
    if (action==='provision' && p.path==='interface/lte/esim') {
      fields.append(node('p','Provision the current physical eUICC. Verify its EID and carrier charges before submitting the single-use activation code.','wide'))
    }
    editFields(p,fields,row,action)
    if (review) {
      fields.prepend(node('p','Review draft '+review.record+'. Only matching names, addresses and basic settings were copied. Re-enter credentials and check all values. Saving adds a disabled entry and keeps the original draft.','wide'))
      const state=form.elements.namedItem('disabled')
      if (state) state.disabled=true
      submit.textContent='Add disabled entry'
    }
  }
  const original=new Map([...new FormData(form)].filter(([key])=>!hidden(key)))
  form.onsubmit=async event=>{
    event.preventDefault()
    if (saving || submit.disabled || read || p!==current) return
    const attrs=Object.create(null)
    for (const [k,v] of new FormData(form)) {
      if (moving && k==='destination') { attrs.destination=v; continue }
      const f=p.index.get(k)
      if (typeof v!=='string' || !f || f.ro || k==='.id' || (action==='set' && f.addOnly)) continue
      if (action==='set' && !diagnostic && v===original.get(k)) continue
      if (!v && (hidden(k) || action!=='set' || !['contents','comment','days','note','lease-script','script',
          'on-up','on-down','bypass-tunnel','egress-hop','attachment','multihoming-peer','update-app','update-image',
          'environment','required-mounts','src-address','dst-address','hidden-menus','mac-management-list',
          'network-interface','listen','connect-to','lan','neighbor-group','send-parent','doh-bootstrap',
          'doh-servers','dns-servers','domains','forward-to','url','rate-limit','pause-duration'].includes(k)
          && !(p.path==='ip/dns/adlist' && k==='file') && !(p.path==='ip/dns/static' && k==='address')
          && !(p.path==='certificate/settings' && k==='builtin-trust-store-custom')
          && !(p.path==='certificate/scep-ra' && k==='ca-identity')
          && !(p.path==='ip/ipsec/mode-config' && ['static-dns','split-include'].includes(k))
          && !(p.path==='ip/ipsec/policy/group' && k==='proposal')
          && !(p.path==='ip/ipsec/identity' && ['keymat-provider','ppk-id','policy-template-group','mode-configuration','key','remote-key','my-id','remote-id'].includes(k))
          && !(p.path==='system/keymat-provider' && ['requested-key-id','ca-certificate'].includes(k))
          && !(p.path==='tool/sms' && k==='allowed-numbers')
          && !(p.path==='tool/netwatch' && ['up-script','down-script','test-script'].includes(k))
          && !(p.path==='ipv6/dhcp-relay' && ['trusted-relays','dhcp-options','link-address'].includes(k))
          && !(p.path==='ip/socks/access' && ['user','src-port'].includes(k))
          && !(p.path==='tool/sniffer' && ['file-name','mac-address','src-mac-address','dst-mac-address','mac-protocol','ip-address','src-ip-address','dst-ip-address','ipv6-address','src-ipv6-address','dst-ipv6-address','ip-protocol','src-port','dst-port','vlan'].includes(k))
          && !(p.path==='interface/wireless/wireless-sniffer-settings' && k==='file-name')
          && !(k==='capture-interface' && ['tool/sniffer','interface/wireless/wireless-sniffer-settings'].includes(p.path))
          && !(k==='routes' && p.path==='interface/ovpn-server')
          && !(k==='ipv6-routes' && p.path==='interface/ovpn-server')
          && !(p.path==='tr069-client' && ['connection-request-address','connection-request-url','connection-request-username'].includes(k))
          && !(p.path==='interface/sstp-client' && k==='proxy')
          && !(p.path==='interface/pppoe-server' && k==='service')
          && !(p.path==='tool/bandwidth-server' && ['ipv4-allowed-networks','peer-id'].includes(k))
          && !(p.path==='interface/pppoe-client' && ['ac-name','ac-mac-address','service','host-uniq','allow'].includes(k))
          && !(p.path==='tool/e-mail' && k==='ca-certificate')
          && !(p.path==='container/mounts' && k==='sha256')
          && !(p.path==='app/settings' && k==='download-path')
          && !(p.path==='tool/graphing' && k==='sample-interval')
          && !(p.path==='certificate/scep-server' && ['authority','ca-certificate','next-ca-certificate'].includes(k))
          && !(p.path==='ip/proxy' && ['error-message','cache-administrator'].includes(k))
          && !(p.path.startsWith('interface/ovpn-') && ['ipv6-address','tun-server-ipv6','push-routes','push-routes-ipv6','address-pool','ipv6-pool-start'].includes(k))
          && !(p.path==='interface/pppoe-server/server' && k==='pppoe-over-vlan-range')
          && !(p.path==='ip/firewall/service-port' && k==='sip-timeout')
          && !(['ip/route','ip/route/routes','ipv6/route'].includes(p.path) && ['interface','gateway','pref-source'].includes(k))
          && !(p.path==='ipv6/dhcp-relay' && k==='dhcp-options')
          && !((p.path==='quick-set' || p.path.startsWith('quick-set/')) && ['lan-ports','wan-address','wan-gateway','dhcp-server-range','limit-download-speed','upload','download'].includes(k))
          && !(p.path==='ip/kid-control' && k.startsWith('unlimited-rate-')))) continue
      if (p.path==='ip/ipsec/key' && k==='public-key' && /PRIVATE KEY/.test(v)) {
        showProblem('The key field accepts a public key only. Keep private keys on their original devices.')
        return
      }
      if (k==='policy' && ['system/script','system/scheduler'].includes(p.path)) {
        const rights=v.split(',').map(right=>right.trim())
        if (!rights.includes('read') || new Set(rights).size!==rights.length ||
            rights.some(right=>!['read','write','policy','test'].includes(right))) {
          showProblem('Include read and use each of read, write, policy and test at most once.')
          return
        }
        attrs[k]=rights.join(',')
        continue
      }
      attrs[k]=v
    }
    if (review) attrs.disabled='true'
    if (action==='set' && !Object.keys(attrs).length) { closeEditor(); return }
    saving=submit.disabled=true
    try {
      const out=await applyAction(p,action,row,attrs)
      if (action==='export-public-key' && ['ip/ipsec/key','user/ssh-keys/private'].includes(p.path) && out?.['public-key']) {
        if (p.path==='user/ssh-keys/private') fileDownload(out.name+'.pub',out['public-key']+'\n')
        else fileDownload(out.name+'.pem','-----BEGIN PUBLIC KEY-----\n'+out['public-key'].match(/.{1,64}/g).join('\n')+'\n-----END PUBLIC KEY-----\n')
      }
      sheet.close()
      if (p.path==='user/skin' || (p.path==='app/settings' && 'show-in-webfig' in attrs)) { location.reload(); return }
      if (p.path==='certificate/otp' && out?.['enrollment-url']) {
        window.prompt('Copy this private, single-use enrollment URL now. It cannot be displayed again.',out['enrollment-url'])
      }
      if (current!==p) return
      if (['system/identity','quick-set'].includes(p.path) && attrs.name) $('identity').textContent=attrs.name
      await loadPage(true)
      if (current===p && $('notice').hidden) {
        if (p.path==='interface/wifi/capsman/routeros/cap' && ['onboard','resume','cancel'].includes(action)) {
          const updated=rows.find(r=>r['.id']===row['.id'])
          if (updated) showEnrollmentStatus(updated)
          return
        }
        notice(p.path==='system/package'?(action==='verify'?'Image files · '+out.integrity:action==='unschedule'?'Pending change canceled.':'Change scheduled for the next reboot.'):
          action==='remove'?'Entry removed.':diagnostic?'Diagnostic finished.':['publish','send'].includes(action)?'Message sent.':editing?'Changes saved.':label+' completed.',true)
        if (!editing && !moving && action!=='remove') showOutput(out)
      }
    } catch (err) {
      if (current===p && Object.keys(attrs).some(hidden)) {
        for (const input of form.querySelectorAll('input[type="password"]')) input.value=''
        showProblem('Unable to save these settings. Check the fields and re-enter the credentials.')
      } else if (current===p) showProblem(err.message)
    } finally { saving=submit.disabled=false }
  }
  if (!sheet.open) sheet.showModal()
  fields.scrollTop=0
  if (editing || moving) fields.querySelector('input,textarea,select')?.focus()
}
function consolePage() {
  const box=panel('OpenROS management commands')
  const form=node('form','','terminal'), input=node('input'), output=node('pre')
  input.required=true
  input.placeholder='/interface print'
  input.setAttribute('aria-label','Management command')
  input.autocomplete='off'
  input.spellcheck=false
  const execute=node('button','Execute','primary')
  const suggestions=node('datalist')
  suggestions.id='readCommands'
  for (const p of pages.values()) {
    if (!p.local && p.actions.includes('print')) suggestions.append(new Option(pageName(p),'/'+p.path.replaceAll('/',' ')+' print'))
  }
  input.setAttribute('list',suggestions.id)
  form.append(input,suggestions,execute)
  form.onsubmit=async event=>{
    event.preventDefault()
    if (execute.disabled) return
    execute.disabled=true
    output.textContent='Running…'
    try { output.textContent=(await request('/api/exec','POST',{cmd:input.value})).stdout }
    catch (err) { output.textContent=err.message }
    finally { execute.disabled=false; input.focus() }
  }
  box.append(node('p','Enter a management menu and verb, followed by key=value arguments. Shell commands are unavailable.','count'),form,output)
  $('content').replaceChildren(box)
  input.focus()
}
function tablePage(p,preserve) {
  const tools=$('tools'), main=$('content')
  const all=new Set(p.all)
  for (const row of rows) {
    for (const key of Object.keys(row)) {
      if (key!=='.id' && !hidden(key) && !['contents','source','on-event','lease-script','on-up','on-down','script'].includes(key)) all.add(key)
    }
  }
  const liveColumns={
    'ip/cloud/back-to-home-user':['name','client-address','active','allow-lan','expires','last-handshake','rx-bytes','tx-bytes','disabled'],
    'system/figman/connect':['name','connect-to','listen','port','state','last-contact','disabled'],
    'system/figman/remote':['tag','store','rdescription','received','digest','disabled'],
    'file/cloud-backup':['name','connection','status','size','date','download-name'],
    'interface/monitor-slaves':['bonding','port','status','active','speed','duplex','link-failures','partner-system-id'],
    'interface/ovpn-client':['name','actual-interface','connect-to','port','protocol','status','disabled'],
    'interface/ovpn-server':['server','user','address','connected','connected-since','rx-bytes','tx-bytes','disabled'],
    'interface/ovpn-server/server':['name','local-address','port','network','protocol','clients','status','disabled'],
    'ip/kid-control/device':['name','user','mac-address','ip-address','activity','bytes','packets','disabled'],
    'ip/reverse-proxy':['interface','listen-address','listen-port','sni','upstream-name','ip-address','port','status','disabled'],
    'tool/netwatch':['host','type','status','last-change','interval','timeout','disabled'],
    'app':['name','state','memory-current','memory-max','start-on-boot','image','update-image'],
    'interface/wifi/capsman/routeros/cap':['name','radio-mac','phase','onboarding','step','detail','next-action','attempts','updated-at'],
    'interface/vpls/bgp-vpls':['name','bridge','site-id','state','advertised','discovered','forwarding','bundle-mode','bundle-state','active-links'],
    'interface/vpls/bgp-vpls/lag':['bgp-vpls','bonding','interface','link','selected','collecting','distributing','rx-bytes','tx-bytes']
  }
  const defaults=liveColumns[p.path]?.filter(k=>all.has(k)) || (p.columns.length?p.columns:[...all].slice(0,10))
  columns=(preferences.get(p.path) || defaults).filter(k=>all.has(k))
  if (!columns.length) columns=defaults.slice()
  const filter=node('input'), field=node('select')
  field.id='filterField'
  field.setAttribute('aria-label','Filter column')
  field.add(new Option('All columns',''))
  for (const key of all) field.add(new Option(label(key),key))
  if (preserve && all.has(preserve.field)) field.value=preserve.field
  filter.type='search'
  filter.id='filter'
  filter.placeholder='Filter entries'
  filter.setAttribute('aria-label','Filter entries')
  filter.value=preserve?.query || ''
  filter.oninput=field.onchange=()=>{offset=0; renderRows()}
  if (has('add')) tools.append(button(p.path==='certificate/otp'?'Generate':'+ Add',()=>openEditor('add'),'primary'))
  const globalCommand=globalCommands.get(p.path)
  if (globalCommand && has(globalCommand)) tools.append(control(globalCommand,{}))
  if (p.path==='interface/lte/esim' && has('provision')) tools.append(control('provision',{}))
  tools.append(field,filter)
  if (all.size) tools.append(columnPicker([...all],defaults))
  const selection=node('div','','selection')
  selection.id='selection'
  selection.hidden=true
  const result=panel()
  result.id='results'
  if (p.local==='catalog') {
    const overview=node('div','','cards')
    const statuses=['Managed','Read only','Configuration only','Unavailable']
    for (const status of statuses) {
      const card=button(status,()=>{
        field.value='status'
        filter.value=status
        offset=0
        renderRows()
      },'card')
      card.append(node('strong',String(rows.filter(row=>row.status===status).length)))
      overview.append(card)
    }
    main.append(overview)
  }
  main.append(selection,result)
  renderRows()
}
const unboundMenu=p=>p.unavailable || p.status==='Configuration only'
function catalog() {
  return [...pages.values()].filter(p=>!p.local).map(p=>({
    path:p.path,group:p.group,menu:p.menu,tab:p.tab,package:p.package,module:p.module,
    status:p.status,actions:p.actions.map(actionLabel).join(', '),hint:p.hint,
    'unbound-fields':p.sourceFields.filter(k=>unboundMenu(p) || !p.index.has(k)).join(', '),
    'unbound-actions':p.sourceActions.filter(k=>unboundMenu(p) || !p.actions.includes(k.toLowerCase().replaceAll(' ','-'))).join(', ')
  }))
}
function reference(p) {
  if (p.local) return
  const omitted=p.sourceFields.filter(key=>unboundMenu(p) || !p.index.has(key))
  const actions=p.sourceActions.filter(name=>unboundMenu(p) || !p.actions.includes(name.toLowerCase().replaceAll(' ','-')))
  const info=node('details','','reference')
  info.append(node('summary','Menu details'))
  const inside=node('dl')
  for (const [key,value] of [
    ['Menu path','/'+p.path],
    ['Package',p.package],
    ['Menu module',p.module],
    ['Available actions',p.actions.map(actionLabel).join(', ') || 'None'],
    ['Unbound fields',omitted.map(title).join(', ')],
    ['Unbound actions',actions.join(', ')]
  ]) {
    if (value) inside.append(node('dt',key),node('dd',value))
  }
  info.append(inside)
  $('content').append(info)
}
async function readPage(p) {
  if (p.local==='catalog') return catalog()
  if (p.local==='features') return (await request('/api/features')).features
  if (!p.actions.includes('print') && !p.actions.includes('getall')) return []
  const result=await request(route(p))
  return Array.isArray(result)?result:[result]
}
function showEnrollmentStatus(row) {
  notice([row.name,row.detail,row['next-action']].filter(Boolean).join(' · '),
    ['observing','complete','cancelled'].includes(row.onboarding))
}
function observeEnrollment(p,token) {
  if (generation!==token || p.path!=='interface/wifi/capsman/routeros/cap' ||
      !rows.some(r=>r.onboarding==='observing')) return
  timer=setTimeout(async()=>{
    if (generation!==token) return
    try {
      if ($('editor').open || saving || document.hidden) return
      const data=await readPage(p)
      if (generation!==token || $('editor').open || saving) return
      const id=selected?.['.id']
      const watching=new Set(rows.filter(r=>r.onboarding==='observing').map(r=>r['.id']))
      rows=data
      selected=id?rows.find(r=>r['.id']===id):null
      renderRows()
      status(true)
      const finished=rows.find(r=>watching.has(r['.id']) && r.onboarding!=='observing')
      if (finished) showEnrollmentStatus(finished)
    } catch (err) {
      if (generation===token) { status(false); notice(err.message) }
    } finally { observeEnrollment(p,token) }
  },3000)
}
async function loadPage(keep=false) {
  clearTimeout(timer)
  const token=++generation
  const p=pages.get(location.hash.slice(1)) || pages.get('overview')
  const review=draftReview?.path===p.path?draftReview:null
  draftReview=null
  const preserve=keep && current===p?{field:$('filterField')?.value,query:$('filter')?.value}:null
  if (!preserve) { order=undefined; offset=0 }
  selected=null
  current=p
  if (p.group) expanded.add(p.group)
  if ($('editor').open) $('editor').close()
  setRail(false)
  heading(p)
  const tools=$('tools'), main=$('content')
  tools.replaceChildren()
  main.replaceChildren(node('p','Loading…','hint'))
  notice()
  navigation()
  try {
    if (p.local==='overview') return await overview(token)
    if (p.local==='console') { status(true); return consolePage() }
    if (p.unavailable) {
      main.replaceChildren()
      if (p.package && p.package!=='routeros' && pages.has('system/package')) {
        main.append(linkTo(pages.get('system/package'),'Review installed packages'))
      }
      if (p.path==='terminal') main.append(linkTo(pages.get('console'),'Open management console'))
      reference(p)
      $('status').textContent='Unavailable'
      $('status').className=''
      return
    }
    const data=await readPage(p)
    if (generation!==token) return
    rows=data
    status(true)
    main.replaceChildren()
    if (!p.single) {
      tablePage(p,preserve)
      observeEnrollment(p,token)
      if (review) await openEditor('add',review.values,review)
    }
    else {
      const row=rows[0] || {}
      for (const action of rowActions(row)) {
        const b=control(action,row)
        if (action==='set') b.classList.add('primary')
        tools.append(b)
      }
      if (rows.length) {
        const result=panel()
        for (const entry of rows) result.append(details(entry))
        main.append(result)
      } else if (!tools.childElementCount) main.append(node('div','No settings returned.','empty'))
    }
    reference(p)
  } catch (err) {
    if (generation===token) { main.replaceChildren(); status(false); notice(err.message) }
  }
}
$('jump').oninput=navigation
$('jump').onkeydown=e=>{
  if (e.key==='Enter') $('nav a')?.click()
}
$('packages').onchange=navigation
$('menu').onclick=()=>setRail(!$('rail').classList.contains('open'))
$('refresh').onclick=()=>{ if (current) loadPage(true) }
$('cancel').onclick=$('close').onclick=closeEditor
$('editor').oncancel=e=>{ if (saving) e.preventDefault() }
$('editor').onclose=()=>{
  if ($('editor').open) return
  $('fields').replaceChildren()
  $('rowActions').replaceChildren()
  $('record').onsubmit=null
}
document.addEventListener('keydown',event=>{
  if ($('editor').open) return
  if ((event.ctrlKey || event.metaKey) && event.key.toLowerCase()==='k') {
    event.preventDefault()
    setRail(true)
    $('jump').focus()
    $('jump').select()
  } else if (event.key==='Escape') setRail(false)
})
document.addEventListener('click',event=>{
  for (const picker of document.querySelectorAll('.picker[open]')) {
    if (!picker.contains(event.target)) picker.open=false
  }
})
window.addEventListener('resize',()=>{const canvas=document.querySelector('canvas'); if(canvas) traffic(canvas)})
request('/api/dashboard').then(d=>{
  $('identity').textContent=d.identity
  $('version').textContent=d.resource.version
}).catch(()=>{ $('version').textContent='Device status unavailable' })
loadMenu().catch(err=>{notice(err.message); status(false)})
