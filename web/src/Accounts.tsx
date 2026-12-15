import {useState,useEffect,type FormEvent} from 'react'
import {ArrowRight,Download,FileText,Search} from 'lucide-react'
import {api,Chart,Details,Empty,Fields,Table,State,useLoad,when,fmt,label,metric, type Row} from './shared'
import {Assistant,Timeline} from './Insights'
import {LiveMemory} from './LiveMemory'
import {AccountErrors} from './AccountErrors'
import {Inspection} from './Inspection'
import {ResourceCharts} from './ResourceCharts'
export function AccountList({server,search,setSearch,tick,target='overview',heading}:{target?:string,heading?:string,server:string,search:string,setSearch:(s:string)=>void,tick:number}){
 const [page,setPage]=useState(0),limit=50
 const query=new URLSearchParams({q:search,limit:String(limit),offset:String(page*limit)})
 if(server)query.set('server_id',server)
 const {value,error}=useLoad<Row[]>(()=>api('/accounts?'+query),query.toString()+tick)
 return <section className="card"><div className="section"><h2>{target==='overview'?'حساب‌های هاستینگ':heading+' · انتخاب حساب'}</h2><label className="search"><Search size={16}/><input aria-label="جستجوی حساب" placeholder="نام کاربری، دامنه یا IP" value={search} onChange={e=>{setSearch(e.target.value);setPage(0)}}/></label></div>{value?<Table rows={value} onRow={r=>location.hash='account/'+r.id+'/'+target} cols={[[ 'نام کاربری',r=><b>{r.username}</b>],['دامنه',r=>fmt(r.domain)],['سرور',r=>r.server_name],['وضعیت',r=>label(r.status??'unknown')]]}/>:<State error={error}/>}<div className="actions"><button disabled={page===0} onClick={()=>setPage(page-1)}>قبلی</button><button disabled={(value?.length??0)<limit} onClick={()=>setPage(page+1)}>بعدی</button></div></section>
}
const tabs:Record<string,string>={overview:'نمای کلی',resources:'منابع',processes:'پردازش‌ها',events:'خطاها',performance:'عملکرد وب',databases:'دیتابیس',email:'ایمیل',integrity:'یکپارچگی فایل',cron_jobs:'زمان‌بندی',backups:'بکاپ و بازیابی',timeline:'خط زمانی',notes:'یادداشت‌ها',assistant:'دستیار تشخیص',report:'تحلیل و گزارش'}
export function Account({id,hours,tick,role,initialTab,eventId}:{initialTab?:string,eventId?:number,id:string,hours:number,tick:number,role:string}){
 const tab=initialTab && Object.hasOwn(tabs,initialTab)?initialTab:'overview'
 const [change,bump]=useState(0),[msg,notify]=useState(''),[busy,wait]=useState(false),[op,setOp]=useState('diagnostics')
 const [catalog,setCatalog]=useState<Row>(),[catalogStatus,setCatalogStatus]=useState(''),[attempt,retry]=useState(0)
 useEffect(()=>{
   if(tab!=='backups')return
   let active=true
   async function refresh(){
     setCatalog(undefined);setCatalogStatus('در حال دریافت بکاپ‌های همین حساب از Agent…')
     try{
       let job=await api('/accounts/'+id+'/backup-catalog','POST',{})
       for(let n=0;active && n<45 && ['pending','running'].includes(job.status);n++){
         await new Promise(resolve=>setTimeout(resolve,1000))
         if(!active)return
         job=await api('/operations/'+job.id)
       }
       if(!active)return
       if(job.status!=='success')throw Error('پاسخ تازه دریافت نشد؛ اتصال و نسخهٔ Agent را بررسی کنید.')
       setCatalog(job.result);setCatalogStatus('پاسخ Agent · '+when(job.updated_at))
     }catch(e){if(active)setCatalogStatus((e as Error).message)}
   }
   void refresh()
   return ()=>{active=false}
 },[id,tab,attempt])
 const [restore,setRestore]=useState<{source:string,item:Row}|null>(null)
 const [whm,setWhm]=useState('')
 const [audience,setAudience]=useState('technical')
 const reportUrl='/accounts/'+id+'/report?hours='+hours+'&audience='+audience
 const {value:a,error}=useLoad<Row>(()=>api('/accounts/'+id),[id,tick,change].join(':'),true)
 const monitor=tab==='overview'||tab==='resources'
 const [reading,setReading]=useState<Row>()
 const h=useLoad<Row[]>(()=>monitor?api('/accounts/'+id+'/history?hours='+hours):Promise.resolve([]),[id,hours,tick,monitor].join(':'))
 const extra=useLoad<any>(()=>tab==='notes'?api('/accounts/'+id+'/notes'):tab==='report'?api(reportUrl):Promise.resolve(null),[tab,id,change,tick,hours,audience].join(':'))
 const services=a?.services??{},metrics=a?.metrics??{}
 async function submit(e:FormEvent<HTMLFormElement>,note=false){e.preventDefault();const f=e.currentTarget;const d=new FormData(f);wait(true);notify('')
 try{if(note){await api('/accounts/'+id+'/notes','POST',{text:d.get('text')});notify('یادداشت ثبت شد.')}else{const r=await api('/operations','POST',{account_id:id,kind:op,confirmation:true,idempotency_key:crypto.randomUUID(),...(op!=='diagnostics'?{otp:d.get('otp')}:{}),params:op==='restore_preview'?{backup_id:d.get('backup_id')}:{}});notify('عملیات ثبت شد · '+r.id)}f.reset();bump(c=>c+1)}catch(err){notify((err as Error).message)}finally{wait(false)}}
 if(!a)return <State error={error}/>
 return <><a href="#accounts" className="back"><ArrowRight size={16}/> حساب‌های هاستینگ</a><section className="card"><div className="section"><div><h2 dir="auto">{a.username}</h2><small>{a.server_name} · {fmt(a.domain)}</small></div><span className="pill">{label(a.status??'unknown')}</span></div>{a.stale&&<div className="notice">آخرین دادهٔ این حساب قدیمی است · {when(a.observed_at)}</div>}<div className="tabs">{Object.entries(tabs).map(([k,v])=><button key={k} className={tab===k?'active':''} onClick={()=>{location.hash='account/'+id+'/'+k;setRestore(null);notify('')}}>{v}</button>)}</div>
 {monitor&&<><Inspection id={id} onReading={setReading}/><LiveMemory id={id} snapshot={a} reading={reading} history={h.value??[]}/>{h.value?<ResourceCharts rows={h.value} hours={hours}/>:<State error={h.error}/>}</>}
 {tab==='overview'&&<AccountErrors id={id} hours={hours} compact/>}
 {tab==='overview'&&<Fields data={Object.fromEntries(['username','domain','server_name','status','package','panel','last_seen'].filter(k=>a[k]!=null).map(k=>[k,a[k]]))}/>}
 {tab==='resources'&&<Fields data={metrics}/>}
 {tab==='processes'&&<Table rows={a.processes??[]} cols={['pid','name','state','cpu_percent','memory_bytes','elapsed_seconds'].map(k=>[label(k),r=>metric(k,r[k])])}/>}
 {tab==='events'&&<AccountErrors id={id} hours={hours} initialEvent={eventId}/>}
 {tab==='email'&&<Details data={Object.keys(metrics).some(k=>k.includes('mail'))?Object.fromEntries(Object.entries(metrics).filter(([k])=>k.includes('mail'))):[]}/>}
 {tab==='databases'&&<Details data={services.databases??(metrics.database_count!=null?{database_count:metrics.database_count}:[])}/>}
 {tab==='backups'&&<><div className="actions"><span role="status">{catalogStatus}</span><button onClick={()=>retry(n=>n+1)}>دریافت دوباره</button></div>{[['jet_catalog','نسخه‌های کامل JetBackup 5'],['cpanel_archives','Full Account Backup در پوشهٔ اصلی حساب cPanel']].map(([key,title])=><section className="subitem" key={key}><h2>{title}</h2>{catalog?.[key]==null?<Empty>فهرست این منبع هنوز از Agent دریافت نشده است.</Empty>:Array.isArray(catalog[key])&&catalog[key].length?catalog[key].map((item:Row,i:number)=><div className="subitem" key={item.backup_id??item.name??i}><Fields data={item}/>{['server_admin','super_admin'].includes(role)&&<button onClick={()=>{setRestore({source:key,item});setWhm('');requestAnimationFrame(()=>document.getElementById('restore-selection')?.scrollIntoView({block:'center'}))}}>بازگردانی همین نسخه</button>}</div>):<Details data={catalog[key]}/>}</section>)}{services.backups&&<section><h2>بایگانی‌های ساخته‌شده با Agent</h2><Details data={services.backups}/></section>}</>}
 {tab==='backups'&&restore&&<section id="restore-selection" className="subitem"><h2>بازگردانی حساب {a.username}</h2><Fields data={restore.item}/><p>{restore.source==='jet_catalog'?'در WHM وارد JetBackup 5 شوید. در بخش Accounts همین حساب و نسخه را با تاریخ و مقصد بالا انتخاب کنید و جزئیات Restore را بررسی کنید.':'در WHM بخش Transfer or Restore a cPanel Account را باز کنید و آرشیو با نام بالا را برای بازیابی انتخاب یا بارگذاری کنید.'}</p><p>تأیید نهایی در WHM انجام می‌شود. بازیابی روی حساب فعال می‌تواند داده‌های جدیدتر مشتری را جایگزین کند.</p><form onSubmit={e=>{e.preventDefault();if(/^[a-z0-9][a-z0-9.-]*$/i.test(whm))window.open('https://'+whm+':2087/','_blank','noopener,noreferrer')}}><label>نام میزبان یا IP مدیریتی WHM همین سرور<input value={whm} required pattern="[a-zA-Z0-9.\-]+" dir="ltr" onChange={e=>setWhm(e.target.value.trim())}/></label><div className="actions"><button>ورود به WHM برای بازگردانی</button><button type="button" onClick={()=>setRestore(null)}>بستن</button></div></form></section>}
 {tab==='backups'&&services.latest_panel_backup&&<Fields data={{latest_panel_backup:services.latest_panel_backup}}/>}
 {tab==='assistant'&&<Assistant key={hours} id={id} hours={hours}/>}
 {tab==='timeline'&&<Timeline id={id} hours={hours} tick={tick}/>}
 {['cron_jobs','performance','integrity'].includes(tab)&&(services[tab]!=null?<Details data={services[tab]}/>:<Empty>Agent برای این حساب داده‌ای از این قابلیت ارسال نکرده است.</Empty>)}
 {tab==='notes'&&<>{extra.value?<Details data={extra.value}/>:<State error={extra.error}/>}<form onSubmit={e=>submit(e,true)}><label>یادداشت پشتیبانی<textarea name="text" required maxLength={2000}/></label><button disabled={busy}>ثبت یادداشت</button></form></>}
 {tab==='report'&&<label>مخاطب گزارش <select value={audience} onChange={e=>setAudience(e.target.value)}><option value="technical">تیم فنی</option><option value="support">مشتری</option></select></label>}
 {tab==='report'&&(extra.value?<><div className="actions"><FileText size={18}/><strong>گزارش فنی حساب</strong><button onClick={()=>{const u=URL.createObjectURL(new Blob([JSON.stringify(extra.value,null,2)],{type:'application/json'}));const el=document.createElement('a');el.href=u;el.download='report-'+id+'.json';el.click();setTimeout(()=>URL.revokeObjectURL(u),5000)}}><Download size={15}/>دریافت JSON</button><a href={'/api/v1'+reportUrl+'&format=csv'}>دریافت CSV</a><a href={'/api/v1'+reportUrl+'&format=html'} target="_blank" rel="noreferrer">نسخهٔ HTML و چاپ PDF</a></div><Details data={extra.value}/></>:<State error={extra.error}/>)}
 </section>{tab==='resources'&&(h.value?<Chart rows={h.value} keys={Object.keys(metrics).filter(k=>typeof metrics[k]==='number')}/>:<State error={h.error}/>)}
 {tab==='backups'&&role!=='support'&&<details className="card"><summary>ابزارهای دستی Agent</summary><p>برای گرفتن گزارش تشخیصی یا کار با بایگانی محلی حساب، درخواست ثبت کنید. نتیجه در «عملیات پشتیبانی» نمایش داده می‌شود.</p><form onSubmit={e=>submit(e)}><label>نوع عملیات<select value={op} onChange={e=>setOp(e.target.value)}><option value="diagnostics">بررسی تشخیصی</option>{['super_admin','server_admin'].includes(role)&&<><option value="backup_home">بایگانی فایل‌های حساب</option><option value="restore_preview">بازیابی در پوشهٔ تازه</option></>}</select></label>{op==='restore_preview'&&<label>شناسهٔ نسخه<input name="backup_id" required dir="ltr"/></label>}{op!=='diagnostics'&&<label>کد جدید احراز هویت<input name="otp" required pattern="[0-9]{6}" dir="ltr"/></label>}<label className="check"><input type="checkbox" required/> اجرای این عملیات روی حساب {a.username} را تأیید می‌کنم.</label><button disabled={busy}>ثبت درخواست</button></form></details>}{msg&&<p role="status" className="notice">{msg}</p>}</>
}

