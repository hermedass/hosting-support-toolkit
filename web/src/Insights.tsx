import {useState,type FormEvent} from 'react'
import {api,Details,Empty,Table,State,useLoad,when,label,type Row} from './shared'
export function Timeline({id,hours,tick}:{id:string,hours:number,tick:number}){
 const r=useLoad<Row[]>(()=>api('/accounts/'+id+'/timeline?hours='+hours),[id,hours,tick].join(':'))
 return r.value?<Table rows={r.value} cols={[[ 'زمان',x=>when(x.observed_at)],['نوع',x=>label(x.type)],['شرح',x=>x.summary]]}/>:<State error={r.error}/>
}
export function Assistant({id,hours}:{id:string,hours:number}){
 const [reply,set]=useState<Row>(),[error,fail]=useState(''),[busy,wait]=useState(false)
 async function send(e:FormEvent<HTMLFormElement>){e.preventDefault();const question=new FormData(e.currentTarget).get('question');wait(true);fail('');set(undefined)
 try{set(await api('/accounts/'+id+'/analysis','POST',{question,hours}))}catch(err){fail((err as Error).message)}finally{wait(false)}}
 return <><form onSubmit={send}><label>پرسش دربارهٔ این حساب<textarea name="question" required maxLength={1000} placeholder="خطای 503 با کدام تغییر منابع هم‌زمان بوده است؟"/></label><button className="primary" disabled={busy}>{busy?'در حال بررسی شواهد…':'بررسی شواهد'}</button></form>{error&&<State error={error}/>} {reply&&<Details data={reply}/>}</>
}
export function Thresholds({id,role}:{id:number,role:string}){const [rev,refresh]=useState(0),[msg,notify]=useState('');const [key,setKey]=useState('cpu_percent')
 const {value,error}=useLoad<Row>(()=>api('/servers/'+id+'/thresholds'),id+':'+rev)
 if(!value)return <State error={error}/>
 async function save(e:FormEvent<HTMLFormElement>){e.preventDefault();const d=new FormData(e.currentTarget);try{await api('/servers/'+id+'/thresholds/'+key,'PUT',{warning:Number(d.get('warning')),critical:Number(d.get('critical'))});refresh(v=>v+1);notify('آستانه ثبت شد.')}catch(err){notify((err as Error).message)}}
 return <details><summary>آستانه‌های هشدار</summary>{['super_admin','server_admin'].includes(role)?<form onSubmit={save} key={key+rev}><label>سنجه<select value={key} onChange={e=>setKey(e.target.value)}>{Object.keys(value).map(k=><option key={k} value={k}>{label(k)}</option>)}</select></label><div className="actions">{['warning','critical'].map(k=><label key={k}>{label(k)} (٪)<input name={k} type="number" step=".1" min="0" max="100" required defaultValue={value[key]?.[k]}/></label>)}</div><button>ذخیرهٔ آستانه</button></form>:<Details data={value}/>} {msg&&<p role="status">{msg}</p>}</details>
}

