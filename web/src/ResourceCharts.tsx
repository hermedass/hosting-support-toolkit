import {Cpu, Layers, Globe, TriangleAlert} from 'lucide-react'
import {fa, metric, when, type Row} from './shared'

const series = [
  {key:'cpu_percent',title:'مصرف CPU',color:'#8799ff',Icon:Cpu},
  {key:'process_count',title:'تعداد پردازش',color:'#21bea7',Icon:Layers},
  {key:'http_requests',title:'درخواست وب در هر نمونه',color:'#51b5f7',Icon:Globe},
  {key:'http_5xx',title:'خطای 5xx در هر نمونه',color:'#f2956d',Icon:TriangleAlert},
]

export function ResourceCharts({rows,hours}:{rows:Row[],hours:number}){
  return <section aria-label="نمودارهای مصرف حساب" className="resource-charts">{series.map(({key,title,color,Icon})=>{
    const data=rows.flatMap(r=>typeof r.metrics?.[key]==='number'?[{v:r.metrics[key],t:Date.parse(r.observed_at)}]:[])
    const peak=Math.max(0,...data.map(p=>p.v)), last=data.at(-1)
    const from=data[0]?.t??0, span=Math.max(1,(last?.t??0)-from)
    const x=(t:number)=>6+216*(t-from)/span
    const y=(v:number)=>56-49*v/Math.max(1,peak)
    const segments:string[][]=[]
    for(let i=0;i<data.length;i++){
      if(!i||data[i].t-data[i-1].t>Math.max(180000,hours*10000))segments.push([])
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
        {data.map(p=><circle key={p.t} cx={x(p.t)} cy={y(p.v)} r="1.6" fill={color}><title>{when(p.t)+' · '+metric(key,p.v)}</title></circle>)}</svg>:<p>نمونه‌ای در این بازه ثبت نشده است.</p>}
      <small>{fa(hours)} ساعت اخیر{last?' · اوج '+metric(key,peak):''}</small>
    </article>
  })}</section>
}
