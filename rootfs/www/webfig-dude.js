// Copyright (c) 2026 OpenROS contributors
// SPDX-License-Identifier: MIT
// https://github.com/PawanOsman/OpenROS
// Passive topology. Only authenticated OpenROS inventory and cached measurements.
const dudeMap = (() => {
  const maps='dude/network-maps/network-map', elements=maps+'-elements'
  const palette = status => {
    if (['alarm','down','timeout','error'].includes(status)) return '#ab2b25'
    if (['ok','observed','up','sampling','configured'].includes(status)) return '#087660'
    if (['unknown','stale','pending','unseen'].includes(status)) return '#975000'
    return '#63717c'
  }
  function svg(tag, attrs, text) {
    const el=document.createElementNS('http://www.w3.org/2000/svg',tag)
    for (const [key,val] of Object.entries(attrs)) el.setAttribute(key,val)
    if (text != null) el.textContent=text
    return el
  }
  const shorten=(value,max)=>String(value || '').length>max?String(value).slice(0,max-1)+'…':String(value || '')
  const groups=row=>String(row.groups || '').split(',').filter(Boolean)
  function duration(text) {
    let seconds=0
    if (/^\d\d?:\d\d:\d\d(\.\d+)?$/.test(text)) {
      const [h,m,s]=text.split(':').map(Number)
      seconds=h*3600+m*60+s
    } else {
      for (const match of String(text || '').matchAll(/([\d.]+)(us|ms|s|m|h|d)?/g)) {
        seconds+=Number(match[1])*({us:1e-6,ms:1e-3,s:1,m:60,h:3600,d:86400}[match[2]] || 1)
      }
    }
    return Math.min(86400,Math.max(5,seconds || 30))
  }
  function icon(item) {
    const match=/^(\d{1,2})x(\d{1,2})\/([a-f0-9]{1,256})$/.exec(item['image-bitmap'] || '')
    if (!match) return null
    const w=Number(match[1]), h=Number(match[2])
    if (!w || !h || w>32 || h>32) return null
    const pixels=BigInt('0x'+match[3]).toString(2).padStart(w*h,'0')
    let d=''
    for (let i=0;i<w*h;i++) if (pixels[i]==='1') d+='M'+(i%w)+' '+Math.floor(i/w)+'h1v1h-1Z'
    const scale=Math.min(48,Math.max(6,Number(item['image-scale'] || 100)*.26))/Math.max(w,h)
    return svg('path',{d,fill:'#334d58',transform:'translate('+(-w*scale/2)+' '+(-h*scale/2)+') scale('+scale+')'})
  }
  function select(title, values, selected) {
    const el=node('select')
    el.setAttribute('aria-label',title)
    for (const [key,label] of values) el.add(new Option(label,key,false,key===selected))
    return el
  }
  function rate(value) {
    if (value==null || value==='') return '—'
    const n=Number(value)
    return n>=1e6?(n/1e6).toFixed(1)+'M':n>=1000?(n/1000).toFixed(1)+'k':String(n)
  }
  let map='', group='', zoom=null, focus='', paused=false
  let cancel=()=>{}
  return records=>{
    cancel()
    const path=current.path
    if (path!==maps && path!==elements) return null
    const panel=node('section','','dudeMap'), tools=node('div','','dudeTools')
    const diagram=node('div','','dudeDiagram'), details=node('div','','dudeDetails')
    const note=node('span','Loading map…')
    note.setAttribute('role','status')
    details.setAttribute('aria-live','polite')
    panel.append(tools,note,diagram,details)
    let active=true, timer, busy=false, choices=[], data=[], delay=30
    cancel=()=>{active=false;clearTimeout(timer)}
    const valid=()=>active && panel.isConnected && current.path===path
    const ids=new Set(records.map(r=>r['.id']))
    function plan() {
      clearTimeout(timer)
      if (valid() && !paused) timer=setTimeout(refresh,delay*1000)
    }
    function draw() {
      const item=choices.find(r=>r.name===map) || choices[0]
      const top=diagram.scrollTop,left=diagram.scrollLeft
      tools.replaceChildren()
      diagram.replaceChildren()
      details.replaceChildren()
      if (!item) {
        note.textContent='No matching maps. Add a network map to begin.'
        return
      }
      if (map!==item.name) { map=item.name; zoom=null; focus=''; group='' }
      const entries=data.filter(r=>r['network-map']===map)
      const members=entries.filter(r=>r.type==='device' || r.type==='network')
      const available=[...new Set(members.flatMap(groups))].sort()
      if (!available.includes(group)) group=''
      const shown=members.filter(r=>!group || groups(r).includes(group))
      const choose=select('Network map',choices.map(r=>[r.name,r.name]),map)
      const filter=select('Device group',[['','All groups'],...available.map(k=>[k,k])],group)
      const scale=node('input')
      scale.type='range'
      scale.min='10'; scale.max='400'; scale.step='5'
      scale.value=String(zoom ?? item['default-zoom'] ?? 100)
      scale.setAttribute('aria-label','Map zoom')
      const value=node('span',scale.value+'%')
      const toggle=button(paused?'Resume':'Pause',()=>{
        paused=!paused
        toggle.textContent=paused?'Resume':'Pause'
        if (paused) clearTimeout(timer)
        else refresh(true)
      })
      function update() { draw();plan() }
      choose.onchange=()=>{map=choose.value;zoom=null;focus='';group='';update()}
      filter.onchange=()=>{group=filter.value;focus='';update()}
      tools.append(choose,filter,scale,value,button('Reset zoom',()=>{zoom=null;update()}),toggle)
      delay=Math.min(duration(item['label-refresh-interval']),...shown.map(r=>duration(r['label-refresh-interval'] || '1d')))
      note.textContent=item.status+' · '+shown.length+' nodes · '+(item.alarms || 0)+' alarms · '+delay+' s refresh'
      if (!yes(item.enabled) || !shown.length) {
        note.textContent+=!yes(item.enabled)?' · Map disabled':' · Add a map element or a passive discovery rule.'
        return
      }
      const links=new Map(),services=new Map()
      for (const row of entries) {
        const dest=row.type==='link'?links:row.type==='service'?services:null
        if (!dest) continue
        if (!dest.has(row.device)) dest.set(row.device,[])
        dest.get(row.device).push(row)
      }
      const heights=shown.map(row=>Math.max(88,36+32*(links.get(row.device)?.length || 0)))
      const height=60+heights.reduce((a,b)=>a+b,0)
      const picture=svg('svg',{viewBox:'0 0 948 '+height,role:'group','aria-label':'Topology for '+map})
      function size() {
        picture.setAttribute('width',948*Number(scale.value)/100)
        picture.setAttribute('height',height*Number(scale.value)/100)
        value.textContent=scale.value+'%'
      }
      scale.oninput=()=>{zoom=Number(scale.value);size()}
      size()
      picture.append(svg('text',{x:18,y:26,'font-size':14,'font-weight':600,fill:'#264552'},'OpenROS'),
        svg('path',{d:'M51 35 V'+(height-34),fill:'none',stroke:'#a9bdc5','stroke-width':2}))
      let offset=45
      const buttons=[]
      function inspect(row,nodeButton) {
        for (const control of buttons) control.setAttribute('aria-pressed',String(control===nodeButton))
        focus=row['.id']
        const parts=[row.device,row['device-type'],row.addresses,row.groups,row.status,row.services,row.image,row.url]
        for (const edge of links.get(row.device) || []) {
          const label=[edge.parent,edge.interface,edge.speed && edge.speed+' Mbit/s'].filter(Boolean).join(' / ')
          parts.push(label+(edge['rx-rate']==null?'':' · RX '+rate(edge['rx-rate'])+' · TX '+rate(edge['tx-rate'])+' bit/s'))
        }
        details.replaceChildren(...parts.filter(Boolean).map(s=>node('span',s)))
      }
      shown.forEach((row,i)=>{
        const center=offset+heights[i]/2
        offset+=heights[i]
        const color=palette(row.status)
        const actual=links.get(row.device) || []
        const markers=services.get(row.device) || []
        const branch=svg('g',{transform:'translate(0 '+center+')'})
        const name=row.label || row.device
        if (!actual.length) {
          branch.append(svg('text',{x:84,y:4,fill:'#627680','font-size':12},
            row.type==='network'?'Configured prefix':row.device==='local'?'Local device':'No observed link'))
        }
        actual.forEach((edge,j)=>{
          const y=(j-(actual.length-1)/2)*32
          const pattern={solid:'none',dotted:'1 6',dashed:'9 5'}[edge.style] || 'none'
          const text=[edge.parent,edge.interface].filter(Boolean).join(' / ')
          const label=shorten(text,22)+(edge['rx-rate']==null?'':'   ↓'+rate(edge['rx-rate'])+'  ↑'+rate(edge['tx-rate']))
          branch.append(svg('path',{d:'M51 '+y+' H317 L357 0',fill:'none',stroke:'#748f9c',
            'stroke-dasharray':pattern,'stroke-linecap':'round','stroke-width':Number(edge.thickness) || 1}),
            svg('text',{x:72,y:y-8,'font-size':12,fill:'#365767'},label))
        })
        const control=svg('g',{tabindex:0,role:'button','aria-label':name+' · '+row.status,
          'aria-pressed':'false',transform:'translate(377 0)'})
        buttons.push(control)
        const shape=row.shape==='diamond'?svg('path',{d:'M0 -30 L35 0 L0 30 L-35 0Z'}):
          row.shape==='ellipse'?svg('ellipse',{rx:32,ry:29}):svg('rect',{x:-32,y:-28,width:64,height:56,rx:8})
        shape.setAttribute('stroke',color)
        shape.setAttribute('stroke-width',2)
        shape.setAttribute('fill','#fff')
        control.append(svg('title',{},name),svg('rect',{x:-39,y:-36,width:594,height:72,rx:8,fill:'transparent'}),shape,
          icon(row) || svg('text',{x:0,y:5,fill:color,'font-weight':600,'font-size':14,'text-anchor':'middle'},
            row.type==='network'?'CIDR':String(row['device-type']||row.device).slice(0,2).toUpperCase()),
          svg('text',{x:48,y:-6,'font-size':14,'font-weight':600,fill:'#244252'},shorten(name,35)),
          svg('text',{x:48,y:15,'font-size':12,fill:color},shorten([row.status,row.addresses].filter(Boolean).join(' · '),42)))
        for (const [j,marker] of markers.slice(0,3).entries()) {
          const text=marker.label+' · '+marker.status
          control.append(svg('text',{x:342,y:-15+j*18,'font-size':12,fill:palette(marker.status)},shorten(text,29)))
        }
        if (!markers.length && row['service-status'] && row['service-status']!=='unmonitored') {
          control.append(svg('text',{x:342,y:4,'font-size':12,fill:palette(row['service-status'])},'Services · '+row['service-status']))
        }
        control.onclick=()=>inspect(row,control)
        control.onkeydown=event=>{
          if (event.key==='Enter' || event.key===' ') {event.preventDefault();inspect(row,control)}
          if (event.key==='ArrowDown' || event.key==='ArrowUp') {
            event.preventDefault()
            const k=i+(event.key==='ArrowDown'?1:-1)
            buttons[k]?.focus()
          }
        }
        branch.append(control)
        picture.append(branch)
      })
      diagram.append(picture)
      const currentIndex=Math.max(0,shown.findIndex(r=>r['.id']===focus))
      inspect(shown[currentIndex],buttons[currentIndex])
      diagram.scrollTop=top;diagram.scrollLeft=left
    }
    async function refresh(force=false) {
      if (!valid() || busy) return
      if (!force && (document.hidden || panel.contains(document.activeElement))) { plan();return }
      busy=true
      try {
        const [a,b]=await Promise.all([request('/rest/'+maps),request('/rest/'+elements)])
        if (!valid()) return
        choices=path===maps && $('filter').value.trim()?a.filter(r=>ids.has(r['.id'])):a
        data=path===elements && $('filter').value.trim()?b.filter(r=>ids.has(r['.id'])):b
        draw()
      } catch (error) {
        if (valid()) {
          note.textContent='Map unavailable · '+error.message
          diagram.replaceChildren()
          details.replaceChildren()
        }
      } finally { busy=false;plan() }
    }
    queueMicrotask(()=>refresh(true))
    return panel
  }
})()
