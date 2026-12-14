import {useEffect,useRef,useState, type ReactNode} from 'react'
import {Box, Inbox} from 'lucide-react'

export type Row = Record<string,any>
export let csrf=''
export function setCsrf(value:string){csrf=value}
export async function api(path:string, method='GET', body?:unknown) {
  const r=await fetch('/api/v1'+path,{method,headers:{'Content-Type':'application/json','X-CSRF-Token':csrf},credentials:'same-origin',body:body===undefined?undefined:JSON.stringify(body)})
  const data=await r.json().catch(()=>({}))
  if(!r.ok){
    if(r.status===401 && path!='/sessions' && path!='/me') window.dispatchEvent(new Event('session-expired'))
    const detail=data.detail??data.message??data.error?.message
    throw new Error(typeof detail==='string'?detail:'درخواست انجام نشد ('+r.status+')')
  }
  return data
}
export function useLoad<T>(load:()=>Promise<T>,key:string,keepPrevious=false){
  const fn=useRef(load);fn.current=load
  const [result,set]=useState<{key:string,value?:T,error?:string}>({key:''})
  useEffect(()=>{let alive=true
    fn.current().then(value=>{if(alive)set({key,value})}).catch(e=>{if(alive)set({key,error:e.message})})
    return ()=>{alive=false}
  },[key])
  return result.key===key || (keepPrevious && result.value!==undefined)?result:{key}
}
export const fa=(v:number)=>Number(v).toLocaleString('fa-IR',{maximumFractionDigits:1})
export function fmt(v:unknown){if(v==null||v==='')return 'نامشخص'; if(typeof v==='number')return fa(v);if(typeof v==='boolean')return v?'بله':'خیر';return String(v)}
export const when=(v:any)=>v?new Date(v).toLocaleString('fa-IR'):'هنوز دریافت نشده'
export function metric(k:string,v:any){
  if(v==null)return 'نامشخص'
  if(typeof v!=='number')return fmt(v)
  if(k.includes('bytes')){const i=Math.min(4,Math.max(0,Math.floor(Math.log(Math.max(1,v))/Math.log(1024))));return fa(v/1024**i)+' '+['B','KiB','MiB','GiB','TiB'][i]+(k.includes('per_second')?'/s':'')}
  return fa(v)+(k.includes('percent')?'٪':'')
}
export const labels:Record<string,string>={panel:'کنترل‌پنل',package:'بسته',summary:'خلاصه',confirmed:'یافته‌های تأییدشده',possible_causes:'علت‌های احتمالی',recommendations:'اقدام‌های پیشنهادی',correlations:'شواهد هم‌زمان',health:'سلامت',unknown:'نامشخص',generated_at:'زمان گزارش',account:'حساب',events:'رویدادها',metrics:'منابع',findings:'یافته‌ها',latest_panel_backup:'آخرین بکاپ پنل',authenticated_mail_submissions:'ارسال احرازشده',database_count:'تعداد دیتابیس',mailbox_count:'تعداد صندوق‌ها',status_code:'وضعیت HTTP',response_ms:'زمان پاسخ (میلی‌ثانیه)',certificate_valid:'اعتبار گواهی',certificate_expires:'پایان اعتبار گواهی',cpu_percent:'مصرف CPU',memory_percent:'مصرف حافظه',disk_percent:'مصرف دیسک',disk_free_bytes:'فضای آزاد',memory_total_bytes:'کل حافظه',memory_bytes:'حافظهٔ پردازش‌ها',process_count:'شمار پردازش‌ها',php_processes:'پردازش PHP',read_bytes_per_second:'خواندن دیسک',write_bytes_per_second:'نوشتن دیسک',load1:'بار یک دقیقه',load5:'بار پنج دقیقه',load15:'بار پانزده دقیقه',network_rx_bytes:'دریافت شبکه',network_tx_bytes:'ارسال شبکه',kind:'نوع',severity:'شدت',source:'منبع',message:'شرح',name:'نام',state:'وضعیت',elapsed_seconds:'زمان اجرا (ثانیه)',username:'نام کاربری',domain:'دامنه',status:'وضعیت',backup_id:'شناسهٔ نسخه',size_bytes:'حجم',created_at:'زمان ایجاد',observed_at:'زمان مشاهده',services:'سرویس‌ها',cron_jobs:'زمان‌بندی‌ها',backups:'نسخه‌ها',server_name:'نام سرور',author:'نویسنده',text:'متن',active:'فعال',offline:'قطع ارتباط',online:'متصل',warning:'هشدار',critical:'بحرانی',info:'اطلاعات',open:'باز',resolved:'رفع شده',acknowledged:'تأیید شده',role:'نقش',action:'اقدام',operator:'کارشناس',id:'شناسه',server_id:'شناسهٔ سرور',account_id:'شناسهٔ حساب',pending:'در صف',running:'در حال اجرا',success:'موفق',failed:'ناموفق',support:'کارشناس پشتیبانی',senior:'کارشناس ارشد',server_admin:'مدیر سرور',super_admin:'مدیر سامانه',diagnostics:'بررسی تشخیصی',backup_home:'بایگانی فایل‌ها',restore_preview:'بازیابی آزمایشی',result:'نتیجه'}
export const label=(s:string)=>labels[s]??s
export function Empty({children}:{children:ReactNode}){return <div className="empty"><Inbox size={29}/><span>{children}</span></div>}
export function State({error}:{error?:string}){return <div className={error?'error':'pending'} role="status">{error||'در حال دریافت اطلاعات…'}</div>}
export function Brand(){return <div className="brand"><i><Box size={29}/></i><div>TALVEX<small>HOSTING CONTROL CENTER</small></div></div>}
export function Fields({data}:{data:Row}){return <dl>{Object.entries(data).map(([k,v])=><div key={k}><dt>{label(k)}</dt><dd>{typeof v==='object'&&v!==null?<Details data={v}/>:metric(k,v)}</dd></div>)}</dl>}
export function Details({data}:{data:any}){if(Array.isArray(data))return data.length?<div className="stack">{data.map((r,i)=><div className="subitem" key={i}><Details data={r}/></div>)}</div>:<Empty>موردی ثبت نشده است.</Empty>;if(data!==null&&typeof data==='object')return <Fields data={data}/>;return <span>{fmt(data)}</span>}
export function Table({cols,rows,empty,onRow}:{cols:[string,(r:Row)=>ReactNode][],rows:Row[],empty?:string,onRow?:(r:Row)=>void}){return rows.length?<div className="tablewrap"><table><thead><tr>{cols.map(([c])=><th key={c}>{c}</th>)}</tr></thead><tbody>{rows.map((r,i)=><tr key={r.id??i} tabIndex={onRow?0:undefined} onKeyDown={e=>{if(onRow&&e.key==='Enter')onRow(r)}} onClick={()=>onRow?.(r)} className={onRow?'clickable':''}>{cols.map(([c,render])=><td key={c}>{render(r)}</td>)}</tr>)}</tbody></table></div>:<Empty>{empty??'موردی در این محدوده ثبت نشده است.'}</Empty>}
export function Chart({rows,keys}:{rows:Row[],keys:string[]}){const available=keys.filter(k=>rows.some(r=>typeof r.metrics?.[k]==='number'));const [chosen,select]=useState(keys[0]);const k=available.includes(chosen)?chosen:available[0]
 const points=rows.filter(r=>typeof r.metrics?.[k]==='number'&&Number.isFinite(Date.parse(r.observed_at))).map(r=>({t:Date.parse(r.observed_at),v:r.metrics[k] as number})).sort((a,b)=>a.t-b.t)
 const cap=Math.max(1,...points.map(p=>p.v)),start=points[0]?.t,end=points.at(-1)?.t??0
 const x=(t:number)=>30+540*(t-start)/Math.max(1,end-start), y=(v:number)=>115-95*v/cap
 return <section className="card"><div className="section"><h2>تاریخچهٔ منابع</h2>{k&&<select value={k} onChange={e=>select(e.target.value)}>{available.map(a=><option key={a} value={a}>{label(a)}</option>)}</select>}</div>{points.length?<><div className="chart" dir="ltr"><svg viewBox="0 0 600 130" role="img" aria-label={label(k)}>{[20,67,115].map(h=><line key={h} x1="30" x2="570" y1={h} y2={h} stroke="#2b3849" strokeDasharray="3 5"/>)}<polyline fill="none" stroke="#35c6be" strokeWidth="2.5" points={points.map(p=>x(p.t)+','+y(p.v)).join(' ')}/>{points.map((p,i)=><circle key={i} cx={x(p.t)} cy={y(p.v)} r={points.length===1?4:2} fill="#35c6be"><title>{when(p.t)+' · '+metric(k,p.v)}</title></circle>)}</svg></div><div className="chartlegend"><span>{when(start)}</span><strong>اوج {metric(k,cap===1?Math.max(...points.map(p=>p.v)):cap)}</strong><span>{when(end)}</span></div></>:<Empty>در بازهٔ انتخابی نمونه‌ای دریافت نشده است.</Empty>}</section>}

