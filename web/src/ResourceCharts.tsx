import {useState} from 'react'
import {Cpu, Layers, Globe, TriangleAlert} from 'lucide-react'
import {fa, metric, when, type Row} from './shared'

const series = [
  {key:'cpu_percent',title:'مصرف CPU',color:'#8799ff',Icon:Cpu},
  {key:'process_count',title:'تعداد پردازش',color:'#21bea7',Icon:Layers},
  {key:'http_requests',title:'درخواست وب در هر نمونه',color:'#51b5f7',Icon:Globe},
  {key:'http_5xx',title:'خطای 5xx در هر نمونه',color:'#f2956d',Icon:TriangleAlert},
]

export function ResourceCharts({history,live,hours}:{history:Row[],live:Row[],hours:number}){
  const [mode,choose]=useState<'live'|'history'>('live')
  const rows=mode==='live'?live:history
  const time=(stamp:number)=>new Date(stamp).toLocaleTimeString('fa-IR')
  return <><div className="section chart-mode"><h2>مصرف حساب</h2><div className="segments">
    <button className={mode==='live'?'active':''} onClick={()=>choose('live')}>زنده · هر ۱۵ ثانیه</button>
    <button className={mode==='history'?'active':''} onClick={()=>choose('history')}>تاریخچه · {fa(hours)} ساعت</button>
  </div></div><section aria-label="نمودارهای مصرف حساب" className="resource-charts">{series.map(({key,title,color,Icon})=>{
    const data=rows.flatMap(r=>typeof r.metrics?.[key]==='number'?[{v:r.metrics[key],t:Date.parse(r.observed_at)}]:[])
    const peak=Math.max(0,...data.map(p=>p.v)), last=data.at(-1)
    const from=data[0]?.t??0, span=Math.max(1,(last?.t??0)-from)
    const x=(t:number)=>6+216*(t-from)/span
    const y=(v:number)=>56-49*v/Math.max(1,peak)
    const segments:string[][]=[]
    for(let i=0;i<data.length;i++){
      if(!i||data[i].t-data[i-1].t>(mode==='live'?35000:Math.max(180000,hours*10000)))segments.push([])
      segments[segments.length-1].push(x(data[i].t)+','+y(data[i].v))
    }
    return <article key={key} style={{borderTopColor:color}}>
      <div><Icon size={16} color={color}/><h3>{title}</h3></div>
      <strong>{last?metric(key,last.v):'—'}</strong>
      {last?<svg viewBox="0 0 228 62" role="img" aria-label={title} direction="ltr">
        <defs><linearGradient id={'fill-'+key} x2="0" y2="1" gradientUnits="objectBoundingBox"><stop stopColor={color} stopOpacity=".33"/><stop offset="1" stopColor={color} stopOpacity=".02"/></linearGradient></defs>
        {[8,32,56].map(h=><line key={h} x1="4" x2="224" y1={h} y2={h} stroke="var(--line)" strokeDasharray="3 4"/>)}
        {segments.map((points,i)=><g key={i}>
          <polygon points={points[0].split(',')[0]+',56 '+points.join(' ')+' '+points[points.length-1].split(',')[0]+',56'} fill={'url(#fill-'+key+')'}/>
          <polyline points={points.join(' ')} fill="none" stroke={color} strokeLinejoin="round" strokeWidth="2"/>
        </g>)}
        {data.map(p=><circle key={p.t} cx={x(p.t)} cy={y(p.v)} r="1.6" fill={color}><title>{when(p.t)+' · '+metric(key,p.v)}</title></circle>)}</svg>:<p>{mode==='live'?'نمونهٔ زندهٔ این سنجه دریافت نشده':'نمونه‌ای در این بازه ثبت نشده است.'}</p>}
      {last&&<div className="spark-times" dir="ltr"><small>{time(from)}</small><small>{time(last.t)}</small></div>}
      <small>{mode==='live'?'۱۵ دقیقهٔ اخیر':fa(hours)+' ساعت اخیر'}{last?' · اوج '+metric(key,peak):''}
      {last&&mode==='live'&&Date.now()-last.t>45000?' · داده قدیمی است':''}</small>
    </article>
  })}</section></>
}
