import {useEffect, useState} from 'react'
import {Activity} from 'lucide-react'
import {ResourceCharts} from './ResourceCharts'
import './live-memory.css'
import {api, Empty, metric, when, type Row} from './shared'

type Reading = {observed_at: string, metrics: Record<string, number>}
type LiveData = {samples: Reading[], active: boolean, uid_available: boolean}

export function LiveMemory({id, snapshot, reading, history,hours}: {id:string, snapshot:Row, reading?:Row, history:Row[],hours:number}) {
  const [data, setData] = useState<LiveData>()
  const [error, setError] = useState('')
  const [source, setSource] = useState('memory_bytes')
  const [openedAt] = useState(Date.now)
  const [cursor, setCursor] = useState<number>()
  useEffect(() => {
    let active = true
    let pending = false
    async function read() {
      if (document.hidden || pending) return
      pending = true
      try {
        const result = await api('/accounts/' + id + '/live')
        if (active) { setData(result); setError('') }
      } catch (e) {
        if (active) setError((e as Error).message)
      } finally { pending = false }
    }
    void read()
    const timer = window.setInterval(read, 15000)
    document.addEventListener('visibilitychange', read)
    return () => { active = false; clearInterval(timer); document.removeEventListener('visibilitychange', read) }
  }, [id])
  const recent = [...(data?.samples ?? [])]
  if(reading && Date.parse(reading.observed_at)>Date.now()-900000)recent.push(reading as Reading)
  const historical = !recent.some(r=>typeof r.metrics[source]==='number')
  const rows = historical ? history : recent
  const ordered = [...new Map(rows.map(r=>[Date.parse(r.observed_at),r])).entries()].sort((a,b)=>a[0]-b[0]).map(([,r])=>r)
  const liveMap=new Map<number,Row>()
  for(const r of recent){
    const t=Date.parse(r.observed_at)
    liveMap.set(t,{...r,metrics:{...liveMap.get(t)?.metrics,...r.metrics}})
  }
  const liveRows=Array.from(liveMap.values()).sort((a,b)=>Date.parse(a.observed_at)-Date.parse(b.observed_at))
  const points = ordered.flatMap(r => typeof r.metrics[source] === 'number' ?
    [{t: Date.parse(r.observed_at), v:r.metrics[source]}] : [])
  const last = points.at(-1)
  const end = last?.t ?? Date.now()
  const start = Math.min(points[0]?.t ?? end, end - 60000)
  const peak = Math.max(0, ...points.map(p => p.v))
  const ceiling = Math.max(1024 * 1024, peak)
  const x = (t: number) => 78 + 754 * (t-start)/(end-start)
  const y = (v: number) => 145 - 122 * v/ceiling
  const gap = historical?Math.max(180000,3*(end-start)/Math.max(1,points.length-1)):35000
  const line = points.map((p,i) => (i && p.t-points[i-1].t<=gap ? 'L' : 'M') + x(p.t)+' '+y(p.v)).join(' ')
  const time = (t: number) => new Date(t).toLocaleTimeString('fa-IR')
  const selected = points.find(p => p.t === cursor) ?? last
  const late = !!last && Date.now()-last.t>45000
  return <><section className="live-memory">
    <div className="section"><div><h2><Activity size={18}/> مصرف RAM حساب</h2><small>{historical&&last?'تاریخچهٔ پایش دوره‌ای · در انتظار نمونهٔ زنده':'پایش ۱۵ثانیه‌ای · ۱۵ دقیقهٔ اخیر'}</small></div>
      <label>منبع حافظه <select value={source} onChange={e=>setSource(e.target.value)}>
        <option value="memory_bytes">مجموع RSS پردازش‌های حساب</option>
        {(rows.some(r=>r.metrics.lve_memory_bytes!=null)||source==='lve_memory_bytes') && <option value="lve_memory_bytes">حافظهٔ CloudLinux LVE</option>}
      </select></label></div>
    {error && <div className="error" role="status">{error}</div>}
    {last ? <>
      <div className="ram-values"><div><small>آخرین مقدار</small><strong>{metric(source,last.v)}</strong></div><div><small>اوج در نمودار</small><b>{metric(source,peak)}</b></div><div><small>زمان نمونه</small><b>{time(last.t)}</b></div></div>
      {late && <small role="status">نمونهٔ تازه‌ای از Agent نرسیده است. برای دریافت مقدار فعلی «بررسی لحظه‌ای» را بزنید.</small>}
      <svg className="ram-chart" direction="ltr" viewBox="0 0 850 174" role="img" aria-label="نمودار زمانی مصرف حافظهٔ حساب"
        onPointerMove={e=>{const svg=e.currentTarget, matrix=svg.getScreenCTM(); if(!matrix)return; const px=new DOMPoint(e.clientX,e.clientY).matrixTransform(matrix.inverse()).x; setCursor(points.reduce((a,b)=>Math.abs(x(a.t)-px)<Math.abs(x(b.t)-px)?a:b).t)}}
        onPointerLeave={()=>setCursor(undefined)}>
        {[0,0.5,1].map(f=><g key={f}><line x1="78" x2="832" y1={y(f*ceiling)} y2={y(f*ceiling)} stroke="var(--line)" strokeDasharray="4 4"/><text x="70" y={y(f*ceiling)+4} textAnchor="end">{metric(source,ceiling*f)}</text></g>)}
        <path d={line} fill="none" stroke="var(--teal)" strokeWidth="2.5"/>
        {points.map(p=><circle key={p.t} cx={x(p.t)} cy={y(p.v)} r={p.t===selected?.t?4.5:2} fill="var(--teal)"><title>{time(p.t)+' · '+metric(source,p.v)}</title></circle>)}
        <text x="78" y="168">{time(start)}</text><text x="832" y="168" textAnchor="end">{time(end)}</text>
      </svg>
      {selected && <small>{time(selected.t)} · {metric(source,selected.v)}</small>}
    </> : <>
      <Empty>{data?.active===false?'این حساب دیگر فعال نیست.':data?.uid_available===false?'شناسهٔ کاربر لینوکس برای این حساب در دسترس نیست.':Date.now()-openedAt>45000?'نمونهٔ زنده دریافت نشده است. اتصال و نسخهٔ Agent این سرور را بررسی کنید.':'در انتظار اولین نمونهٔ RAM از Agent…'}</Empty>
      {snapshot.metrics?.[source]!=null && <small>آخرین نمونهٔ پایش دوره‌ای · {metric(source,snapshot.metrics[source])} · {when(snapshot.observed_at)}</small>}
    </>}
  </section><ResourceCharts live={liveRows} history={history} hours={hours}/></>
}
