import React,{useEffect,useState,type FormEvent} from 'react'
import {createRoot} from 'react-dom/client'
import {Activity, Bell, Boxes, ChevronLeft, CircleCheck, Clock3, Gauge, HardDrive, KeyRound, Layers3, LayoutDashboard, LogOut, Menu, RefreshCw, Search, Server, ShieldCheck, Users, Workflow} from 'lucide-react'
import '@fontsource-variable/vazirmatn'
import './style.css'
import {api,Brand,Chart,Empty,State,Table,fa,label,metric,setCsrf,useLoad,when,type Row} from './shared'
import {Account,AccountList} from './Accounts'
import {Admin} from './Admin'

const nav=[{id:'overview',name:'نمای کلی',icon:LayoutDashboard},{id:'servers',name:'سرورها',icon:Server},{id:'accounts',name:'حساب‌های هاستینگ',icon:Users},{id:'alerts',name:'هشدارها',icon:Bell},{id:'operations',name:'عملیات پشتیبانی',icon:Workflow},{id:'operators',name:'کارشناسان',icon:KeyRound},{id:'audit',name:'ممیزی',icon:ShieldCheck}]
function Login({done}:{done:(r:Row)=>void}){const [msg,err]=useState(''),[busy,wait]=useState(false)
async function login(e:FormEvent<HTMLFormElement>){e.preventDefault();wait(true);err('');try{done(await api('/sessions','POST',Object.fromEntries(new FormData(e.currentTarget))))}catch(x){err((x as Error).message)}finally{wait(false)}}
return <main className="login"><div className="loginbox"><Brand/><h1>ورود به پنل پشتیبانی</h1><form onSubmit={login}><label>نام کاربری<input dir="ltr" name="username" required autoComplete="username" autoFocus/></label><label>رمز عبور<input dir="ltr" name="password" required type="password" autoComplete="current-password"/></label><label>کد احراز هویت<input dir="ltr" name="otp" pattern="[0-9]{6}" maxLength={6} required inputMode="numeric" autoComplete="one-time-code"/></label>{msg&&<State error={msg}/>}<button className="primary" disabled={busy}>{busy?'در حال ورود…':'ورود به سامانه'}<ChevronLeft size={17}/></button></form></div></main>}
function Overview({servers,scope,hours,tick}:{servers:Row[],scope:string,hours:number,tick:number}){
const list=servers.filter(s=>!scope||String(s.id)===scope), first=list[0], [selected,select]=useState('')
const target=list.find(s=>String(s.id)===selected)??first
const summary=useLoad<Row>(()=>api('/overview'+(scope?'?server_id='+encodeURIComponent(scope):'')),scope+':'+tick)
const hist=useLoad<Row[]>(()=>target?api('/servers/'+target.id+'/history?hours='+hours):Promise.resolve([]),[target?.id,hours,tick].join(':'))
return <>{summary.error&&<State error={summary.error}/>}<div className="kpis">{[
{title:'سرورهای ثبت‌شده',v:list.length,Icon:Server,c:'gold'},
{title:'سرورهای آنلاین',v:list.filter(s=>s.online).length,Icon:Activity,c:'teal'},
{title:'حساب‌های هاستینگ',v:summary.value?.accounts,Icon:Layers3,c:'blue'},
{title:'هشدارهای فعال',v:summary.value?.alerts,Icon:Bell,c:'orange'}].map(({title,v,Icon,c})=><div className="kpi" key={title}><div className={'icon '+c}><Icon size={20}/></div><span>{title}</span><b>{v==null?'—':fa(v)}</b></div>)}</div>
<div className="overviewcols"><div><div className="section charthead"><div className="subtitle"><Activity size={17}/>روند مصرف سرور</div>{target&&<select aria-label="سرور نمودار" value={target.id} onChange={e=>select(e.target.value)}>{list.map(s=><option key={s.id} value={s.id}>{s.name}</option>)}</select>}</div>{hist.value?<Chart rows={hist.value} keys={['cpu_percent','memory_percent','disk_percent','load1','network_rx_bytes','network_tx_bytes']}/>:<State error={hist.error}/>}</div>
<section className="card"><div className="section"><h2>وضعیت اتصال</h2><CircleCheck size={18}/></div>{list.length?<><div className="ratio" style={{'--ratio':(100*list.filter(s=>s.online).length/list.length)+'%'} as React.CSSProperties}><span>{fa(list.length)}</span></div><div className="chartlegend"><span>متصل · {fa(list.filter(s=>s.online).length)}</span><span>قطع · {fa(list.filter(s=>!s.online).length)}</span></div></>:<Empty>پس از ثبت سرور، وضعیت اتصال اینجا نمایش داده می‌شود.</Empty>}</section></div>
<section className="card"><div className="section"><h2>آخرین وضعیت سرورها</h2><a href="#servers">مدیریت سرورها ‹</a></div><Table rows={list} empty="برای شروع، سرور را از صفحهٔ مدیریت سرورها ثبت کنید." cols={[[ 'سرور',s=><strong>{s.name}</strong>],['اتصال',s=><span className={'pill '+(s.online?'green':'muted')}>{s.online?'متصل':'قطع ارتباط'}</span>],['CPU',s=>metric('cpu_percent',s.metrics?.cpu_percent)],['RAM',s=>metric('memory_percent',s.metrics?.memory_percent)],['دیسک',s=>metric('disk_percent',s.metrics?.disk_percent)],['آخرین تماس',s=>when(s.last_seen)]]}/></section></>}
function Shell({me,out}:{me:Row,out:()=>void}){const [path,route]=useState(location.hash.slice(1)||'overview'),[scope,filter]=useState(''),[hours,range]=useState(24),[tick,bump]=useState(0),[search,query]=useState(''),[drawer,toggle]=useState(false),[err,showError]=useState('')
useEffect(()=>{const on=()=>{route(location.hash.slice(1)||'overview');toggle(false)};window.addEventListener('hashchange',on);const id=setInterval(()=>{if(!document.hidden)bump(n=>n+1)},60000);return()=>{window.removeEventListener('hashchange',on);clearInterval(id)}},[])
const visible=nav.filter(n=>n.id==='audit'?['server_admin','super_admin'].includes(me.role):n.id!=='operators'||me.role==='super_admin')
const page=path.startsWith('account/')?'account':visible.some(n=>n.id===path)?path:'overview',title=page==='account'?'پروندهٔ حساب':visible.find(n=>n.id===page)?.name
const ss=useLoad<Row[]>(()=>api('/servers'),String(tick)),servers=ss.value??[]
return <div className="layout"><aside className={drawer?'shown':''}><Brand/><div className="navtitle">میز کار</div><nav>{visible.map(n=><a key={n.id} href={'#'+n.id} className={(page===n.id||page==='account'&&n.id==='accounts')?'selected':''}><n.icon size={18}/>{n.name}</a>)}</nav><div className="profile"><i>{String(me.username).slice(0,1).toUpperCase()}</i><div><b>{me.username}</b><small>{label(me.role)}</small></div><button title="خروج" aria-label="خروج" onClick={async()=>{try{await api('/sessions','DELETE');out()}catch(e){showError((e as Error).message)}}}><LogOut size={17}/></button></div></aside>{drawer&&<button className="overlay" onClick={()=>toggle(false)} aria-label="بستن فهرست"/>}
<main className="work"><header><button className="hamburger" onClick={()=>toggle(!drawer)} aria-label="فهرست"><Menu/></button><form className="search topsearch" onSubmit={e=>{e.preventDefault();location.hash='accounts'}}><Search size={16}/><input aria-label="جستجوی سراسری" placeholder="جستجوی نام کاربری یا دامنه…" value={search} onChange={e=>query(e.target.value)}/></form><a className="tool" aria-label="هشدارها" href="#alerts"><Bell size={18}/></a></header>
<div className="content"><div className="title"><div><small>پنل پشتیبانی / {page==='account'?'حساب‌ها':'میز کار'}</small><h1>{page==='overview'?'نمای کلی زیرساخت':title}</h1></div><button title="تازه‌سازی" aria-label="تازه‌سازی" onClick={()=>bump(n=>n+1)}><RefreshCw size={17}/></button></div>
<div className="filters">{page!=='account'&&<label><Server size={15}/><select aria-label="فیلتر سرور" value={scope} onChange={e=>filter(e.target.value)}><option value="">همهٔ سرورها</option>{servers.map(s=><option key={s.id} value={s.id}>{s.name}</option>)}</select></label>}{['overview','account'].includes(page)&&<label><Clock3 size={15}/><select aria-label="بازهٔ زمانی" value={hours} onChange={e=>range(+e.target.value)}>{[1,6,24,168].map(h=><option value={h} key={h}>{fa(h)} ساعت اخیر</option>)}</select></label>}</div>
{(err||ss.error)&&<State error={err||ss.error}/>}
{page==='overview'&&ss.value&&<Overview servers={servers} scope={scope} hours={hours} tick={tick}/>}
{page==='accounts'&&<AccountList key={scope} server={scope} search={search} setSearch={query} tick={tick}/>}
{page==='account'&&<Account key={path} id={encodeURIComponent(path.split('/')[1])} hours={hours} tick={tick} role={me.role}/>}
{['servers','alerts','operations','audit','operators'].includes(page)&&<Admin key={page+':'+scope} page={page} role={me.role} servers={servers} tick={tick} refresh={()=>bump(n=>n+1)} filter={scope}/>}</div></main></div>}
function App(){const [me,set]=useState<Row|null|undefined>(undefined),[error,fail]=useState('')
const accept=(r:Row|null)=>{setCsrf(r?.csrf??'');set(r)}
useEffect(()=>{fetch('/api/v1/me',{credentials:'same-origin'}).then(async r=>{if(r.status===401){accept(null);return}if(!r.ok)throw Error('ارتباط با API برقرار نشد.');accept(await r.json())}).catch(e=>fail(e.message));const logout=()=>accept(null);window.addEventListener('session-expired',logout);return()=>window.removeEventListener('session-expired',logout)},[])
return error?<main className="login"><div className="loginbox"><Brand/><State error={error}/><button onClick={()=>location.reload()}>تلاش مجدد</button></div></main>:me===undefined?<main className="login"><State/></main>:me?<Shell me={me} out={()=>accept(null)}/>:<Login done={accept}/>}
createRoot(document.getElementById('root')!).render(<App/>)

