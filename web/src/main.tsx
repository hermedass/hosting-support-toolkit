import React,{useEffect,useState,type FormEvent} from 'react'
import {createRoot} from 'react-dom/client'
import {Activity, Bell, Boxes, ChevronLeft, CircleCheck, Clock3, Gauge, HardDrive, KeyRound, Layers3, LayoutDashboard, LogOut, Menu, RefreshCw, Search, Server, ShieldCheck, Users, Workflow} from 'lucide-react'
import '@fontsource-variable/vazirmatn'
import './style.css'
import {api,Brand,Chart,Empty,State,Table,fa,label,metric,setCsrf,useLoad,when,type Row} from './shared'
import {Account,AccountList} from './Accounts'
import {Admin} from './Admin'

import {Dashboard} from './Dashboard'
import {workspaces,Roles,EventList,Infra} from './Modules'
import {Globe,Database,FileText,FolderArchive,Notebook,Settings,Plug,Network,SlidersHorizontal,Cpu,ScrollText,Bot,SunMoon} from 'lucide-react'
const core=[{id:'overview',name:'نمای کلی',icon:LayoutDashboard},{id:'servers',name:'سرورها',icon:Server},{id:'accounts',name:'حساب‌های هاستینگ',icon:Users},{id:'alerts',name:'هشدارها',icon:Bell},{id:'operations',name:'عملیات پشتیبانی',icon:Workflow},{id:'operators',name:'کارشناسان',icon:KeyRound},{id:'audit',name:'ممیزی',icon:ShieldCheck}]
const icons=[Cpu,Globe,Database,ScrollText,Network,Boxes,Gauge,Activity,FolderArchive,Bot,ShieldCheck,Notebook,FileText,Settings,Plug,SlidersHorizontal]
const nav=[...core,...Object.entries(workspaces).map(([id,name],i)=>({id,name,icon:icons[i]}))]
const groups=[['پایش زیرساخت',['overview','servers','accounts','resources','processes','performance','databases','services','network','logs']],['عملیات',['alerts','events','operations','backups','assistant','integrity']],['پشتیبانی',['notes','report']],['پنل مدیریت',['operators','roles','settings','integrations','audit']]]
function Login({done}:{done:(r:Row)=>void}){const [msg,err]=useState(''),[busy,wait]=useState(false)
async function login(e:FormEvent<HTMLFormElement>){e.preventDefault();wait(true);err('');try{done(await api('/sessions','POST',Object.fromEntries(new FormData(e.currentTarget))))}catch(x){err((x as Error).message)}finally{wait(false)}}
return <main className="login"><div className="loginbox"><Brand/><h1>ورود به پنل پشتیبانی</h1><form onSubmit={login}><label>نام کاربری<input dir="ltr" name="username" required autoComplete="username" autoFocus/></label><label>رمز عبور<input dir="ltr" name="password" required type="password" autoComplete="current-password"/></label><label>کد احراز هویت<input dir="ltr" name="otp" pattern="[0-9]{6}" maxLength={6} required inputMode="numeric" autoComplete="one-time-code"/></label>{msg&&<State error={msg}/>}<button className="primary" disabled={busy}>{busy?'در حال ورود…':'ورود به سامانه'}<ChevronLeft size={17}/></button></form></div></main>}
function Shell({me,out}:{me:Row,out:()=>void}){const [path,route]=useState(location.hash.slice(1)||'overview'),[scope,filter]=useState(''),[hours,range]=useState(24),[tick,bump]=useState(0),[search,query]=useState(''),[drawer,toggle]=useState(false),[err,showError]=useState('')
useEffect(()=>{const on=()=>{route(location.hash.slice(1)||'overview');toggle(false)};window.addEventListener('hashchange',on);const id=setInterval(()=>{if(!document.hidden)bump(n=>n+1)},60000);return()=>{window.removeEventListener('hashchange',on);clearInterval(id)}},[])
const [light,theme]=useState(localStorage.getItem('hst-theme')==='light')
const accountTabs=['resources','processes','performance','databases','logs','backups','assistant','integrity','notes','report']
const visible=nav.filter(n=>['audit','settings','integrations'].includes(n.id)?['server_admin','super_admin'].includes(me.role):!['operators','roles'].includes(n.id)||me.role==='super_admin')
const page=path.startsWith('account/')?'account':visible.some(n=>n.id===path)?path:'overview',title=page==='account'?'پروندهٔ حساب':visible.find(n=>n.id===page)?.name
const ss=useLoad<Row[]>(()=>api('/servers'),String(tick)),servers=ss.value??[]
return <div className={"layout console "+(light?"light":"")}><aside className={drawer?'shown':''}><Brand/><div className="navscroll">{groups.map(([group,ids])=>{const items=(ids as string[]).map(id=>visible.find(n=>n.id===id)).filter(n=>n!=null);return items.length?<section key={String(group)}><div className="navtitle">{group}</div><nav>{items.map(n=><a key={n.id} href={'#'+n.id} className={page===n.id?'selected':''}><n.icon size={16}/>{n.name}</a>)}</nav></section>:null})}</div><button onClick={()=>{localStorage.setItem('hst-theme',light?'dark':'light');theme(!light)}}><SunMoon size={16}/>{light?'حالت تاریک':'حالت روشن'}</button><div className="profile"><i>{String(me.username).slice(0,1).toUpperCase()}</i><div><b>{me.username}</b><small>{label(me.role)}</small></div><button title="خروج" aria-label="خروج" onClick={async()=>{try{await api('/sessions','DELETE');out()}catch(e){showError((e as Error).message)}}}><LogOut size={17}/></button></div></aside>{drawer&&<button className="overlay" onClick={()=>toggle(false)} aria-label="بستن فهرست"/>}
<main className="work"><header><button className="hamburger" onClick={()=>toggle(!drawer)} aria-label="فهرست"><Menu/></button><form className="search topsearch" onSubmit={e=>{e.preventDefault();location.hash='accounts'}}><Search size={16}/><input aria-label="جستجوی سراسری" placeholder="جستجوی نام کاربری یا دامنه…" value={search} onChange={e=>query(e.target.value)}/></form><a className="tool" aria-label="هشدارها" href="#alerts"><Bell size={18}/></a></header>
<div className="content"><div className="title"><div><small>پنل پشتیبانی / {page==='account'?'حساب‌ها':'میز کار'}</small><h1>{page==='overview'?'نمای کلی زیرساخت':title}</h1></div><button title="تازه‌سازی" aria-label="تازه‌سازی" onClick={()=>bump(n=>n+1)}><RefreshCw size={17}/></button></div>
<div className="filters">{page!=='account'&&<label><Server size={15}/><select aria-label="فیلتر سرور" value={scope} onChange={e=>filter(e.target.value)}><option value="">همهٔ سرورها</option>{servers.map(s=><option key={s.id} value={s.id}>{s.name}</option>)}</select></label>}{['overview','account'].includes(page)&&<label><Clock3 size={15}/><select aria-label="بازهٔ زمانی" value={hours} onChange={e=>range(+e.target.value)}>{[1,6,24,168].map(h=><option value={h} key={h}>{fa(h)} ساعت اخیر</option>)}</select></label>}</div>
{(err||ss.error)&&<State error={err||ss.error}/>}
{page==='overview'&&ss.value&&<Dashboard servers={servers} scope={scope} hours={hours} tick={tick}/>}
{page==='roles'&&<Roles me={me} tick={tick} servers={servers}/>}
{page==='events'&&<EventList key={scope} scope={scope} tick={tick}/>}
{['settings','integrations','network','services'].includes(page)&&<Infra page={page} me={me} scope={scope} servers={servers}/>}
{(page==='accounts'||accountTabs.includes(page))&&<AccountList target={page==='logs'?'events':page==='accounts'?'overview':page} heading={title} key={scope+page} server={scope} search={search} setSearch={query} tick={tick}/>}
{page==='account'&&<Account initialTab={path.split('/')[2]} eventId={Number(path.split('/')[3])||undefined} key={path.split('/')[1]} id={encodeURIComponent(path.split('/')[1])} hours={hours} tick={tick} role={me.role}/>}
{['servers','alerts','operations','audit','operators'].includes(page)&&<Admin key={page+':'+scope} page={page} role={me.role} servers={servers} tick={tick} refresh={()=>bump(n=>n+1)} filter={scope}/>}</div></main></div>}
function App(){const [me,set]=useState<Row|null|undefined>(undefined),[error,fail]=useState('')
const accept=(r:Row|null)=>{setCsrf(r?.csrf??'');set(r)}
useEffect(()=>{fetch('/api/v1/me',{credentials:'same-origin'}).then(async r=>{if(r.status===401){accept(null);return}if(!r.ok)throw Error('ارتباط با API برقرار نشد.');accept(await r.json())}).catch(e=>fail(e.message));const logout=()=>accept(null);window.addEventListener('session-expired',logout);return()=>window.removeEventListener('session-expired',logout)},[])
return error?<main className="login"><div className="loginbox"><Brand/><State error={error}/><button onClick={()=>location.reload()}>تلاش مجدد</button></div></main>:me===undefined?<main className="login"><State/></main>:me?<Shell me={me} out={()=>accept(null)}/>:<Login done={accept}/>}
createRoot(document.getElementById('root')!).render(<App/>)

