import {useEffect,useRef,useState} from 'react';
import {api} from './gateway';

export function ReleaseCheck({status,t,language,onUnauthorized}){
 const [result,setResult]=useState(null),[busy,setBusy]=useState(false),[error,setError]=useState(false);
 const active=useRef(null);
 useEffect(()=>()=>active.current?.abort(),[]);
 async function check(){
  if(active.current)return;
  const controller=new AbortController();active.current=controller;setBusy(true);setError(false);
  try{const data=await api('/api/admin/releases',{signal:controller.signal});if(!controller.signal.aborted)setResult(data);}
  catch(e){if(!controller.signal.aborted){if(e.status===401)onUnauthorized?.();else setError(true);}}
  finally{if(!controller.signal.aborted){active.current=null;setBusy(false);}}
 }
 return <section className="panel" id="release-check">
  <div className="section-heading"><div><h3>{t.releaseCheckTitle}</h3><p className="muted">{t.releaseCheckDetail}</p></div><button id="check-releases" type="button" className="button secondary" disabled={busy} onClick={check}>{busy?t.busy:t.releaseCheckAction}</button></div>
  <dl className="settings-list"><div><dt>{t.releaseInstalled}</dt><dd dir="ltr">{result?.current||status.version}</dd></div>{result?.commit&&<div><dt>{t.releaseCommit}</dt><dd className="wrap-long" dir="ltr">{result.commit.slice(0,12)}</dd></div>}</dl>
  {error&&<p role="status" className="warn">{t.releaseCheckError}</p>}
  {result&&<div><p className="muted small-print">{t.releaseChecked}: {new Date(result.checkedAt).toLocaleString(language)}</p><dl className="settings-list">{[['stable',t.releaseStable],['preview',t.releasePreview]].map(([key,label])=><div key={key}><dt>{label}</dt><dd>{result[key]?<><a href={result[key].url} target="_blank" rel="noopener noreferrer" dir="ltr">{result[key].tag}</a> <span className="badge">{result[key].newer?t.releaseNewer:t.releaseNotNewer}</span></>:t.releaseNone}</dd></div>)}</dl></div>}
  <p className="muted small-print">{t.releaseVerificationNotice}</p>
 </section>;
}
