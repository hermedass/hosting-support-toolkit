import {useEffect, useState} from 'react'
import {Inspection} from './Inspection'
import {api, Empty, State, fa, label, when, useLoad, type Row} from './shared'

function Explanation({id,event,close}:{id:string,event:number,close:()=>void}) {
  const {value,error} = useLoad<Row>(()=>api('/accounts/'+id+'/logs/'+event+'/diagnosis'),id+':'+event)
  return <section className="subitem" aria-label="بررسی خطا">
    <div className="section"><h2>بررسی {value?.event?.message ?? 'خطا'}</h2><button onClick={close}>بستن</button></div>
    {value ? <><strong className="inspect-verdict">{value.verdict}</strong><small>زمان خطا · {when(value.event.observed_at)} · {value.event.domain}</small><p>{value.summary}</p>
      {value.possible_causes.length>0&&<><h3>علت‌های محتمل</h3><ul>{value.possible_causes.map((m:string)=><li key={m}>{m}</li>)}</ul></>}
      {value.evidence.length>0&&<><h3>شواهد در فاصلهٔ دو دقیقه از خطا</h3><dl>{value.evidence.map((e:Row,i:number)=><div key={i}><dt>{e.label}</dt><dd>{e.detail} · <small>{when(e.observed_at)}</small></dd></div>)}</dl></>}
      <Inspection key={event} id={id} event={event} saved={value.last_inspection} diagnosis={value}/>
      <h3>قدم بعدی بررسی</h3><ul>{value.next_steps.map((s:string)=><li key={s}>{s}</li>)}</ul>
    </> : <State error={error}/>}
  </section>
}

export function AccountErrors({id,hours,compact=false,initialEvent}:{id:string,hours:number,compact?:boolean,initialEvent?:number}) {
  const [input,type] = useState('')
  const [q,search] = useState('')
  const [page,go] = useState(0)
  const [event,select] = useState<number|null>(initialEvent??null)
  const [tick,refresh] = useState(0)
  const limit = compact ? 5 : 25
  useEffect(()=>{
    const timer = setInterval(()=>{if(!document.hidden)refresh(n=>n+1)},30000)
    return ()=>clearInterval(timer)
  },[])
  useEffect(()=>{go(0); select(initialEvent??null)},[id,hours,initialEvent])
  const query = new URLSearchParams({q,hours:String(hours),limit:String(limit+1),offset:String(page*limit),errors_only:'true'})
  const {value,error} = useLoad<Row[]>(()=>api('/accounts/'+id+'/logs?'+query),[id,query,tick].join(':'))
  function filter(text:string){type(text);search(text.trim());go(0);select(null)}
  return <section className="account-errors">
    <div className="section"><h2>{compact?'خطاهای اخیر حساب':'جست‌وجوی خطاهای حساب'}</h2>
      <button onClick={()=>filter('503')}>خطاهای ۵۰۳</button></div>
    <form className="search" onSubmit={e=>{e.preventDefault();filter(input)}}><input aria-label="جست‌وجوی خطا" placeholder="کد HTTP، پیام، دامنه یا منبع" maxLength={256} value={input} onChange={e=>type(e.target.value)}/><button>جست‌وجو</button>{q&&<button type="button" onClick={()=>filter('')}>پاک‌کردن</button>}</form>
    {event!==null && <Explanation id={id} event={event} close={()=>select(null)}/>}
    {value ? value.length ? <div className="tablewrap"><table><thead><tr>{['زمان ثبت','خطا','دامنه','تعداد',''].map(k=><th key={k}>{k}</th>)}</tr></thead><tbody>
      {value.slice(0,limit).map(r=><tr key={r.id} className="clickable" onClick={()=>select(r.id)}><td>{when(r.observed_at)}</td><td>{r.message||label(r.kind)}</td><td>{r.domain||'—'}</td><td>{fa(r.count??1)}</td><td><button onClick={()=>select(r.id)}>بررسی علت</button></td></tr>)}</tbody></table></div> : <Empty>در این بازه خطایی با این مشخصات ثبت نشده است.</Empty> : <State error={error}/>}
    {(page>0||(value?.length??0)>limit)&&<div className="actions"><button disabled={!page} onClick={()=>{go(page-1);select(null)}}>قبلی</button><button disabled={(value?.length??0)<=limit} onClick={()=>{go(page+1);select(null)}}>بعدی</button></div>}
  </section>
}
