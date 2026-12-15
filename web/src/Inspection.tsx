import {useEffect, useRef, useState} from 'react'
import {Activity} from 'lucide-react'
import {api, fa, label, metric, when, type Row} from './shared'

export function Inspection({id,event,onReading,saved,diagnosis}:{id:string,event?:number,onReading?:(r:Row)=>void,saved?:Row,diagnosis?:Row}) {
  const [result,show]=useState<Row|undefined>(saved)
  const [copied,setCopied]=useState('')
  const [status,notify]=useState('')
  const [busy,wait]=useState(false)
  const generation=useRef(0)
  async function run() {
    const token=++generation.current
    wait(true);setCopied('');notify('درخواست برای Agent همین سرور ارسال شد…')
    try {
      let job=await api('/accounts/'+id+'/inspect'+(event?'?event_id='+event:''),'POST',{})
      for(let i=0;i<45 && ['pending','running'].includes(job.status);i++){
        await new Promise(resolve=>setTimeout(resolve,1000))
        if(token!==generation.current)return
        job=await api('/operations/'+job.id)
        if(token!==generation.current)return
        if(job.status==='running')notify('Agent در حال اندازه‌گیری و خواندن فایل‌های لاگ است…')
      }
      if(token!==generation.current)return
      if(job.status!=='success')throw Error(job.status==='failed'?'خواندن اطلاعات روی میزبان انجام نشد. هویت حساب و لاگ سرویس hst-agent را بررسی کنید.':'پاسخ تازه نرسید. اتصال و به‌روز بودن Agent را بررسی کنید.')
      show(job.result);onReading?.(job.result);notify('')
    } catch(e){if(token===generation.current)notify((e as Error).message)}
    finally {if(token===generation.current)wait(false)}
  }
  useEffect(()=>{
    if(event&&!saved)void run()
    return ()=>{generation.current++}
  },[id,event])
  return <section className="inspection"><div className="section"><h2>{event?'بررسی فایل‌های لاگ روی میزبان':'وضعیت فعلی حساب'}</h2><button disabled={busy} onClick={run}><Activity size={15}/>{busy?'در حال بررسی…':'بررسی لحظه‌ای'}</button></div>
    {status&&<p role="status">{status}</p>}
    {result&&<><small>پاسخ Agent · {when(result.observed_at)} · {result.domain}</small>
      {!event&&<div className="inspect-values">{Object.entries(result.metrics).map(([k,v])=><span key={k}>{label(k)} <b>{metric(k,v)}</b></span>)}</div>}
      <p>رکوردهای نزدیک به {when(result.window_center)} · حداکثر دو دقیقه فاصله</p>
      {event&&result.sources.some((s:Row)=>s.source==='access'&&s.matches)&&result.sources.every((s:Row)=>!s.matches||s.source==='access')&&
        <p className="notice">در فایل‌های بررسی‌شده فقط پاسخ وب‌سرور پیدا شد. این رکورد علت رد درخواست را ثبت نکرده است.</p>}
      {result.sources.flatMap((s:Row)=>s.records.map((r:Row,i:number)=><article className="log-proof" key={s.file+i}>
        <strong>{r.detail}</strong><code dir="ltr">{r.excerpt}</code><small>{when(r.observed_at)} · {r.scope==='domain'?'همین دامنه':'در سطح حساب'}{r.match_type==='transaction'?' · شناسهٔ تراکنش یکسان':r.match_type==='nearby'?' · تطبیق زمانی؛ شناسهٔ مشترک با رویداد انتخابی در دسترس نیست':''} · <bdi>{s.file}</bdi></small></article>))}
      {!result.sources.some((s:Row)=>s.matches)&&<p>در بخش خوانده‌شدهٔ لاگ‌های این میزبان، رکورد قابل انتسابی در این بازه پیدا نشد.</p>}
      <details><summary>پوشش فایل‌های بررسی‌شده</summary>{result.sources.map((s:Row)=><p key={s.file}><bdi>{s.file}</bdi> · {s.state==='missing'?'فایل پیدا نشد':s.state==='unreadable'?'خواندن ممکن نشد':fa(s.matches)+' تطبیق'+(s.bytes_scanned!=null?' · بررسی '+metric('bytes',s.bytes_scanned)+' از '+metric('bytes',s.file_bytes):s.partial?' · بررسی بخشی از فایل':'')}{s.first_timestamp&&<small> · {when(s.first_timestamp)} تا {when(s.last_timestamp)}</small>}</p>)}</details>
    </>}
    {event&&diagnosis&&<button className="copy-evidence" onClick={async()=>{
      const details=diagnosis.evidence.map((r:Row)=>[r.observed_at,r.label,r.detail].join(' · '))
      const lines=(result?.sources??[]).flatMap((s:Row)=>s.records.map((r:Row)=>[r.observed_at,r.scope,s.file,r.excerpt,r.detail].join(' · ')))
      try{
        await navigator.clipboard.writeText([diagnosis.event.domain,diagnosis.event.observed_at,diagnosis.verdict,...details,...lines,...(result?.sources??[]).map((s:Row)=>s.file+' · '+s.state+' · '+s.matches)].filter(Boolean).join('\n'))
        setCopied('کپی شد')
      }catch{setCopied('متن رکوردها را انتخاب و کپی کنید')}
    }}>{copied||'کپی شواهد این رویداد'}</button>}
  </section>
}
