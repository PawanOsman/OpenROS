// Copyright (c) 2026 OpenROS contributors
// SPDX-License-Identifier: MIT
// https://github.com/PawanOsman/OpenROS
// Mounted inside WebFig. Only graph-specific state lives across table rerenders.
const historyChart = (() => {
  const chartTypes = {
    'tool/graphing/interface-graphs': {
      key: 'interface', groups: [
        ['Throughput', 'bit/s', 'rx-rate', 'tx-rate'],
        ['Packet rate', 'packets/s', 'rx-packet-rate', 'tx-packet-rate']
      ]
    },
    'tool/graphing/queue-graphs': {
      key: 'simple-queue', groups: [
        ['Throughput', 'bit/s', 'rate', 'ingress-rate'], ['Packet rate', 'packets/s', 'packet-rate', 'ingress-packet-rate'],
        ['Dropped packets', 'drops/s', 'drop-rate', 'ingress-drop-rate'], ['Backlog', 'B', 'backlog']
      ]
    },
    'tool/graphing/resource-graphs': {
      key: '', groups: [
        ['Utilization', '%', 'cpu-load', 'memory-used', 'disk-used'],
        ['Available memory', 'B', 'free-memory'], ['Free disk space', 'B', 'free-hdd-space'],
        ['Temperature', '°C', 'temperature']
      ]
    }
  }
  const periods = { recent:'Latest samples', daily:'24 hours', weekly:'7 days', monthly:'31 days', yearly:'366 days' }
  const colors = ['#08765e','#2858b8','#ad5316']
  const names = {
    'rx-rate':'Receive', 'tx-rate':'Transmit', 'rx-packet-rate':'Receive', 'tx-packet-rate':'Transmit',
    'rate':'Egress', 'packet-rate':'Egress', 'drop-rate':'Egress', 'backlog':'Backlog',
    'ingress-rate':'Ingress', 'ingress-packet-rate':'Ingress', 'ingress-drop-rate':'Ingress',
    'cpu-load':'CPU', 'memory-used':'Memory', 'disk-used':'Disk', 'temperature':'Temperature',
    'free-memory':'Available memory', 'free-hdd-space':'Disk space'
  }
  const selections = new Map()
  let cancel = () => {}
  const svg = (name, attrs, content) => {
    const element = document.createElementNS('http://www.w3.org/2000/svg',name)
    for (const [key,value] of Object.entries(attrs)) element.setAttribute(key,value)
    if (content !== undefined) element.textContent = content
    return element
  }
  function choices(label, entries, value) {
    const select = node('select')
    select.setAttribute('aria-label',label)
    for (const [key,name] of entries) select.add(new Option(name,key,false,String(key)===String(value)))
    return select
  }
  const numeric = value => value !== '' && value != null && Number.isFinite(Number(value)) ? Number(value) : null
  function format(value, unit) {
    if (value == null) return '—'
    const base = unit === 'B' ? 1024 : 1000
    const prefixes = unit === 'B' ? ['', 'Ki', 'Mi', 'Gi', 'Ti'] : ['', 'k', 'M', 'G', 'T']
    let power = 0
    while (Math.abs(value) >= base && power < 4) { value /= base; power++ }
    return value.toLocaleString(undefined,{maximumFractionDigits:2}) + ' ' + prefixes[power] + unit
  }
  const local = stamp => new Date(stamp).toLocaleString()
  function exportPoints(data,spec) {
    const metrics=spec.groups.flatMap(([,unit,...keys])=>keys.map(key=>[key,unit]))
    const lines=[['time-utc','target','interval-seconds','metric','unit','value','minimum','maximum','samples']]
    // Only export values returned to this authenticated graph view. Omit gaps.
    for (const point of data.points) {
      const at=Date.parse(point.time)
      if (!Number.isFinite(at)) continue
      for (const [key,unit] of metrics) {
        const value=numeric(point[key])
        if (value==null) continue
        lines.push([new Date(at).toISOString(),data.target,data.resolution,key,unit,value,
          numeric(point[key+'-low'])??value,numeric(point[key+'-high'])??value,
          numeric(point[key+'-samples'])??1])
      }
    }
    const cell=value=>{
      const raw=String(value)
      const safe=typeof value==='string' && /^[=+@\s-]/.test(raw)?"'"+raw:raw
      return '"'+safe.replaceAll('"','""')+'"'
    }
    const csv=lines.map(row=>row.map(cell).join(',')).join('\r\n')+'\r\n'
    const href=URL.createObjectURL(new Blob(['\ufeff',csv],{type:'text/csv;charset=utf-8'}))
    const anchor=document.createElement('a')
    anchor.download='openros-'+data.target.replace(/[^a-z0-9_.-]/gi,'_')+'-'+data.period+'.csv'
    anchor.href=href
    anchor.click()
    setTimeout(()=>URL.revokeObjectURL(href),30000)
  }
  function plot(box, data, group) {
    const [title,unit,...keys] = group
    const points = data.points.map(row=>({row,at:Date.parse(row.time)}))
      .filter(p=>Number.isFinite(p.at)).sort((a,b)=>a.at-b.at)
    const measured = []
    for (const {row} of points) for (const key of keys) {
      for (const field of [key,key+'-low',key+'-high']) {
        const n = numeric(row[field])
        if (n != null) measured.push(n)
      }
    }
    if (!measured.length) {
      const empty = data.status === 'no visible collector'
        ? 'No visible graph rules. Check the target, enabled state and source address permissions.'
        : 'No measurements in this range. Rates need two consecutive samples and some metrics require a sensor.'
      box.replaceChildren(node('p',empty,'hint'))
      return
    }
    const left=104, right=891, top=13, bottom=177
    const first=points[0].at, last=points.at(-1).at
    const low=Math.min(0,...measured), high=unit==='%'?Math.max(100,...measured):Math.max(1,...measured)
    const x = at => first===last ? (left+right)/2 : left+(right-left)*(at-first)/(last-first)
    const y = v => bottom-(bottom-top)*(v-low)/(high-low)
    const chart = svg('svg',{viewBox:'0 0 900 212',role:'img',tabindex:0,
      'aria-label':data.target+' '+title+'. Arrow keys select samples. Home and End select the first and last.'})
    const labelStyle={'font-size':12,fill:'#48606c'}
    for (let i=0;i<=4;i++) {
      const value=low+(high-low)*i/4
      chart.append(svg('line',{x1:left,x2:right,y1:y(value),y2:y(value),stroke:'#dbe4e6'}),
        svg('text',{x:left-9,y:y(value)+4,'text-anchor':'end',...labelStyle},format(value,unit)))
    }
    if (last>first) {
      const opts = last-first<86400000 ? {hour:'2-digit',minute:'2-digit'} : {day:'numeric',month:'short'}
      for (let i=0;i<=4;i++) {
        const stamp=first+(last-first)*i/4
        chart.append(svg('text',{x:x(stamp),y:199,'text-anchor':i===0?'start':i===4?'end':'middle',...labelStyle},
          new Date(stamp).toLocaleString(undefined,opts)))
      }
    }
    const legend=node('div','','trendLegend')
    const stats=node('div','','trendPeriod')
    const readouts=[]
    const summary=[]
    keys.forEach((key,index)=>{
      const color=colors[index]
      const text=node('span','','series'+index)
      legend.append(text)
      readouts.push(text)
      let total=0, count=0, peak=-Infinity, minimum=Infinity
      let line='', lastAt=null
      for (const {row,at} of points) {
        const value=numeric(row[key])
        if (value===null) { lastAt=null; continue }
        const min=numeric(row[key+'-low']) ?? value
        const max=numeric(row[key+'-high']) ?? value
        const weight=numeric(row[key+'-samples']) || 1
        total+=value*weight
        count+=weight
        peak=Math.max(peak,max)
        minimum=Math.min(minimum,min)
        const start=lastAt===null || at-lastAt>data.resolution*1700
        if (max>min) chart.append(svg('line',{x1:x(at),x2:x(at),y1:y(min),y2:y(max),stroke:color,'stroke-opacity':0.25}))
        if (start) chart.append(svg('circle',{cx:x(at),cy:y(value),r:2.6,fill:color}))
        line+=(start?'M':'L')+x(at)+' '+y(value)+' '
        lastAt=at
      }
      chart.append(svg('path',{d:line,fill:'none',stroke:color,'stroke-width':2.15,'stroke-linejoin':'round'}))
      if (count) summary.push(node('span',names[key]+' · min '+format(minimum,unit)+' · avg '+
        format(total/count,unit)+' · max '+format(peak,unit),'series'+index))
    })
    const marker=svg('line',{y1:top,y2:bottom,stroke:'#526674','stroke-dasharray':'4 4'})
    chart.append(marker)
    const stamp=node('time')
    legend.append(stamp)
    let cursor=points.length-1
    function move(i) {
      cursor=Math.max(0,Math.min(points.length-1,i))
      const item=points[cursor]
      stamp.textContent=local(item.at)
      marker.setAttribute('x1',x(item.at))
      marker.setAttribute('x2',x(item.at))
      readouts.forEach((el,j)=>{
        el.textContent=names[keys[j]]+'  '+format(numeric(item.row[keys[j]]),unit)
      })
      chart.setAttribute('aria-label',data.target+' · '+stamp.textContent+' · '+
        readouts.map(el=>el.textContent).join(', ')+'. Use left and right arrows to inspect the timeline.')
    }
    chart.onpointermove=event=>{
      const matrix=chart.getScreenCTM()
      if (!matrix) return
      const px=new DOMPoint(event.clientX,event.clientY).matrixTransform(matrix.inverse()).x
      let nearest=0
      for (let i=1;i<points.length;i++) {
        if (Math.abs(px-x(points[i].at))<Math.abs(px-x(points[nearest].at))) nearest=i
      }
      move(nearest)
    }
    chart.onpointerleave=()=>{ if (document.activeElement!==chart) move(points.length-1) }
    chart.onkeydown=event=>{
      const destination={ArrowLeft:cursor-1,ArrowRight:cursor+1,Home:0,End:points.length-1}
      if (Object.hasOwn(destination,event.key)) { event.preventDefault(); move(destination[event.key]) }
    }
    move(cursor)
    stats.append(...summary)
    const period=node('div','','trendPeriod')
    period.append(node('time',local(first)),node('span',data.period==='recent'?'Measured values':'Averages with minimum–maximum ranges'),node('time',local(last)))
    box.replaceChildren(legend,chart,stats,period)
  }
  return records=>{
    cancel()
    const path=current.path, spec=chartTypes[path]
    if (!spec) return null
    const state=selections.get(path) || {target:'',group:0,period:'recent',paused:false}
    selections.set(path,state)
    const section=node('section','','history'), head=node('div','','trendHead')
    const targets=choices('Graph target',[],state.target)
    const category=choices('Metric',spec.groups.map((g,i)=>[i,g[0]]),state.group)
    const period=choices('Time range',Object.entries(periods),state.period)
    const box=node('div'), status=node('span')
    status.setAttribute('role','status')
    status.textContent='Loading measurements…'
    let serial=0, timer, lastData=null
    cancel=()=>{serial++;clearTimeout(timer)}
    const toggle=button(state.paused?'Resume':'Pause',()=>{
      state.paused=!state.paused
      toggle.textContent=state.paused?'Resume':'Pause'
      clearTimeout(timer)
      if (!state.paused) refresh()
    })
    const download=button('Export CSV',()=>{
      if (lastData?.points.length && valid()) exportPoints(lastData,spec)
    })
    download.disabled=true
    const reload=button('Refresh',()=>refresh(true))
    if (spec.key) head.append(targets)
    head.append(category,period,toggle,reload,download,status)
    section.append(head,box)
    const valid=()=>section.isConnected && current.path===path
    async function refresh(force=false) {
      clearTimeout(timer)
      if (!valid()) return
      const version=++serial
      if (!force && lastData && (document.hidden || box.contains(document.activeElement))) {
        if (!state.paused) timer=setTimeout(refresh,5000)
        return
      }
      try {
        const query=new URLSearchParams({path,target:state.target,period:state.period})
        const data=await request('/api/graphs?'+query)
        if (!valid() || version!==serial) return
        state.target=data.target
        lastData=data
        download.disabled=!data.points.length
        targets.replaceChildren(...data.targets.map(name=>new Option(name,name,false,name===data.target)))
        targets.disabled=!data.targets.length
        status.textContent=data.status+' · '+data.points.length+' points · '+data.resolution+' s interval'
        plot(box,data,spec.groups[state.group])
      } catch (err) {
        if (valid() && version===serial) {
          status.textContent='History unavailable'
          download.disabled=true
          box.replaceChildren(node('p',err.message,'hint'))
          lastData=null
        }
      } finally {
        // A page refresh of never is sent as 0.
        if (valid() && version===serial && !state.paused && lastData?.refresh!==0) {
          timer=setTimeout(refresh,Math.max(10,lastData?.refresh || 30)*1000)
        }
      }
    }
    function changeSelection() {
      lastData=null
      download.disabled=true
      box.replaceChildren()
      status.textContent='Loading measurements…'
      refresh(true)
    }
    targets.onchange=()=>{state.target=targets.value;changeSelection()}
    category.onchange=()=>{state.group=Number(category.value);if (lastData) plot(box,lastData,spec.groups[state.group])}
    period.onchange=()=>{state.period=period.value;changeSelection()}
    if (!state.target && records.length && spec.key) state.target=records[0][spec.key] || ''
    queueMicrotask(refresh)
    return section
  }
})()
