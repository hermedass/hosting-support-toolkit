import {useState,type FormEvent} from 'react'
import {Plus,KeyRound,Copy} from 'lucide-react'
import {api,Details,Empty,Fields,State,Table,useLoad,when,fmt,label,type Row} from './shared'
import {Thresholds} from './Insights'
export function Admin({page,role,servers,tick,refresh,filter}:{page:string,role:string,servers:Row[],tick:number,refresh:()=>void,filter:string}){
 const [msg,status]=useState(''),[secret,setSecret]=useState(''),[busy,lock]=useState(false),[expanded,expand]=useState(''),[dialog,open]=useState(false)
 const [pageNo,setPage]=useState(0)
 const query=new URLSearchParams({limit:'50',offset:String(pageNo*50)})
 if(filter)query.set('server_id',filter)
 const {value,error}=useLoad<Row[]>(()=>page==='servers'?Promise.resolve(servers):api('/'+page+'?'+query),JSON.stringify([page,tick,servers,query.toString()]))
 const rows=(value??[]).filter(r=>!filter||!['servers','alerts','operations','audit'].includes(page)||String(page==='servers'?r.id:r.server_id)===filter)
 async function action(fn:()=>Promise<any>,key?:string){if(busy)return;lock(true);status('');setSecret('');try{const r=await fn();if(key)setSecret(r[key]);status('تغییر ثبت شد.');open(false);refresh()}catch(e){status((e as Error).message)}finally{lock(false)}}
 const create=(e:FormEvent<HTMLFormElement>)=>{e.preventDefault();const d=new FormData(e.currentTarget);const body=page==='servers'?{name:d.get('name')}:{username:d.get('username'),password:d.get('password'),role:d.get('role'),server_ids:d.getAll('server_ids')};void action(()=>api('/'+page,'POST',body),page==='servers'?'enrollment_token':'totp_secret')}
 const cols:[string,(r:Row)=>any][]=page==='servers'?[
 ['سرور',r=><strong>{r.name}</strong>],['نام میزبان',r=>fmt(r.hostname)],['اتصال',r=><span className={'pill '+(r.online?'green':'muted')}>{r.online?'متصل':'قطع ارتباط'}</span>],['آخرین تماس',r=>when(r.last_seen)],['جزئیات',r=><button onClick={()=>expand(expanded===String(r.id)?'':String(r.id))}>مشاهده</button>]
 ]:page==='alerts'?[['شدت',r=><span className={'pill '+(r.severity==='critical'?'red':'amber')}>{label(r.severity)}</span>],['شرح',r=>r.message],['حساب',r=>r.account_id?<a href={'#account/'+r.account_id}>باز کردن حساب</a>:'سرور'],['ثبت',r=>when(r.opened_at)],['وضعیت',r=>label(r.status)],['اقدام',r=>r.status==='open'&&role!=='support'?<button disabled={busy} onClick={()=>action(()=>api('/alerts/'+r.id+'/ack','POST',{}))}>تأیید هشدار</button>:null]]
 :page==='operators'?[['نام کاربری',r=>r.username],['نقش',r=>label(r.role)],['سرورها',r=>(r.server_ids??[]).map((id:string)=>servers.find(s=>s.id===id)?.name??id).join('، ')||'—']]
 :page==='operations'?[['نوع',r=>label(r.kind)],['حساب',r=><a href={'#account/'+r.account_id}>مشاهده</a>],['وضعیت',r=>label(r.status)],['زمان',r=>when(r.created_at)],['نتیجه',r=><Details data={r.result??r.error}/>]]
 :[['زمان',r=>when(r.created_at??r.timestamp)],['اقدام',r=>r.action],['کارشناس',r=>fmt(r.actor??r.username??r.operator)],['هدف',r=>fmt(r.target??r.account_id??r.server_id)]]
 const selected=rows.find(r=>String(r.id)===expanded)
 return <section className="card"><div className="section"><h2>{({servers:'سرورهای متصل به پنل',alerts:'فهرست هشدارها',operations:'صف و نتیجهٔ عملیات',audit:'رویدادهای ممیزی',operators:'کارشناسان پنل'} as Record<string,string>)[page]}</h2>{role==='super_admin'&&['servers','operators'].includes(page)&&<button className="primary" onClick={()=>{open(!dialog);setSecret('')}}><Plus size={16}/>{page==='servers'?'افزودن سرور':'افزودن کارشناس'}</button>}</div>
 {dialog&&<form onSubmit={create} className="subitem">{page==='servers'?<label>نام نمایشی سرور<input name="name" required maxLength={100}/></label>:<><label>نام کاربری<input dir="ltr" name="username" required/></label><label>رمز عبور<input dir="ltr" autoComplete="new-password" type="password" name="password" minLength={12} required/></label><label>نقش<select name="role">{['support','senior','server_admin','super_admin'].map(r=><option key={r} value={r}>{label(r)}</option>)}</select></label><fieldset><legend>دسترسی به سرورها</legend>{servers.map(s=><label key={s.id} className="check"><input type="checkbox" name="server_ids" value={s.id}/>{s.name}</label>)}</fieldset></>}<button disabled={busy}>ثبت</button></form>}
 {msg&&<p className="notice" role="status">{msg}</p>}{secret&&<div className="secret"><KeyRound size={18}/><strong>{page==='servers'?'کد ثبت Agent':'کلید راه‌اندازی MFA'}</strong><code dir="ltr">{secret}</code><button onClick={()=>navigator.clipboard.writeText(secret).catch(()=>status('کد را دستی کپی کنید.'))}><Copy size={14}/>کپی</button><button onClick={()=>setSecret('')}>بستن</button></div>}
 {value?<Table cols={cols} rows={rows}/>:<State error={error}/>}
 {['alerts','audit','operations'].includes(page)&&<div className="actions"><button disabled={pageNo===0} onClick={()=>setPage(pageNo-1)}>قبلی</button><button disabled={rows.length<50} onClick={()=>setPage(pageNo+1)}>بعدی</button></div>}
 {selected&&page==='servers'&&<div className="subitem"><h2>{selected.name}</h2><Thresholds id={selected.id} role={role}/><Fields data={{metrics:selected.metrics??{},services:selected.services??{},capabilities:selected.capabilities??{}}}/>{role==='super_admin'&&<form onSubmit={e=>{e.preventDefault();action(()=>api('/servers/'+selected.id+'/enrollment','POST',{}),'enrollment_token')}}><label className="check"><input required type="checkbox"/> صدور کد تازه برای اتصال مجدد این سرور را تأیید می‌کنم.</label><button disabled={busy}>صدور کد اتصال</button></form>}</div>}</section>
}

