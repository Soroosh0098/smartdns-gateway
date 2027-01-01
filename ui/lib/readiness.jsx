import {useEffect,useState} from 'react';
import {api} from './gateway';
import {Modal} from './components';

function useDashboardReadiness(managed,onUnauthorized){
 const [checks,setChecks]=useState(null);
 useEffect(()=>{
  if(!managed)return;
  const controller=new AbortController();
  Promise.allSettled([api('/api/admin/dashboard/gateway',{signal:controller.signal}),api('/api/admin/dashboard/backup',{signal:controller.signal})]).then(results=>{
   if(controller.signal.aborted)return;
   if(results.some(r=>r.status==='rejected'&&r.reason?.status===401)){onUnauthorized?.();return;}
   setChecks({gateway:results[0].status==='fulfilled'?results[0].value:null,backup:results[1].status==='fulfilled'?results[1].value:null});
  });
  return()=>controller.abort();
 },[managed?.revision]);
 return checks;
}
export function SetupReadiness({managed,status,t,navigate,onUnauthorized}){
 const checks=useDashboardReadiness(managed,onUnauthorized);
 const [open,setOpen]=useState(!status.devices.length);
 const focus=(id)=>{navigate(id);requestAnimationFrame(()=>document.getElementById('nav-'+id)?.focus());};
 const tlsReady=['valid','expiring'].includes(status.certificate?.state);
 const anyClient=status.devices.some(d=>{const p=managed?.access?.find(x=>x.id===d.id);return !d.disabled&&(!p?.expiresAt||p.expiresAt>Date.now()/1000);});
 const worker=checks?.gateway?.worker;
 const archive=checks?.backup?.backup;
 const items=[
  {id:'gateway',title:t.setupGateway,detail:t.setupGatewayDetail,done:!!worker?.online&&tlsReady},
  {id:'devices',title:t.setupEnroll,detail:t.setupEnrollDetail,done:anyClient},
  {id:'diagnostics',title:t.setupConnectivity,detail:t.setupConnectivityDetail,done:null},
  {id:'operations',title:t.setupRecovery,detail:t.setupRecoveryDetail,done:!!archive?.hostBundle}
 ];
 return <section className="panel" id="setup-readiness"><div className="section-heading"><div><h3>{t.setupTitle}</h3><p className="muted">{t.setupIntro}</p></div><button type="button" className="button secondary small-button" aria-expanded={open} aria-controls="setup-steps" onClick={()=>setOpen(!open)}>{open?t.hide:t.setupShow}</button></div>
  {open&&<ol id="setup-steps" className="audit">{items.map((item,i)=><li key={item.id}><span className="badge" aria-label={t.setupStep+' '+(i+1)}>{i+1}</span><div><strong>{item.title}</strong><p className="muted small-print">{item.detail}</p><span className={'device-status '+(item.done?'active':'')}>{item.done?t.setupVerified:item.done===null?t.setupManual:checks===null?t.setupChecking:t.setupReview}</span></div><button type="button" className="button secondary small-button" onClick={()=>focus(item.id)}>{t['nav_'+item.id]}</button></li>)}</ol>}
 </section>;
}
export function OperationAudit({t,language,onUnauthorized}){
 const [data,setData]=useState(null),[error,setError]=useState(false),[reload,setReload]=useState(0);
 useEffect(()=>{const ctrl=new AbortController();api('/api/admin/dashboard/audit',{signal:ctrl.signal}).then(d=>{if(!ctrl.signal.aborted){setData(d);setError(false);}}).catch(e=>{if(!ctrl.signal.aborted){if(e.status===401)onUnauthorized?.();else setError(true);}});return()=>ctrl.abort();},[reload]);
 return <section className="panel" id="operation-audit"><div className="section-heading"><div><h3>{t.operationAuditTitle}</h3><p className="muted">{t.operationAuditDetail}</p></div><button className="button secondary small-button" type="button" onClick={()=>setReload(n=>n+1)}>{t.refresh}</button></div>
 {error||data?.complete===false?<p className="warn" role="status">{t.operationAuditWarning}</p>:null}
 <div className="table-wrap"><table><thead><tr><th scope="col">{t.ctrlArchiveDate}</th><th scope="col">{t.actions}</th><th scope="col">{t.revision}</th><th scope="col">{t.status}</th></tr></thead><tbody>{(data?.events||[]).map(e=><tr key={e.id}><td>{new Date(e.at).toLocaleString(language)}</td><td>{t['operation_'+e.action]||e.action}</td><td dir="ltr">#{e.revision}</td><td className={e.ok?'':'warn'}>{e.ok?t.ctrlSuccess:t.ctrlFailure}</td></tr>)}{!data?.events?.length&&<tr><td colSpan={4}>{data?t.none:t.busy}</td></tr>}</tbody></table></div>
 </section>;
}
export function SessionSecurity({t,onUnauthorized}){
 const [open,setOpen]=useState(false),[busy,setBusy]=useState(false),[error,setError]=useState(false);
 async function revoke(e){e.preventDefault();setBusy(true);setError(false);try{await api('/api/admin/session/revoke-all',{method:'POST',body:{confirm:true}});setOpen(false);onUnauthorized?.();}catch(e){if(e.status===401)onUnauthorized?.();else setError(true);}finally{setBusy(false);}}
 return <section className="panel"><div className="section-heading"><div><h3>{t.sessionSecurityTitle}</h3><p className="muted">{t.sessionSecurityDetail}</p></div><button id="revoke-all-sessions" type="button" className="button secondary danger-text" onClick={()=>{setOpen(true);setError(false);}}>{t.sessionRevokeAll}</button></div>
 <Modal id="session-revoke-modal" open={open} title={t.sessionRevokeAll} description={t.sessionRevokeDetail} closeLabel={t.close} onClose={()=>setOpen(false)} busy={busy}><form onSubmit={revoke}>{error&&<p role="alert" className="warn">{t.ctrl_failed}</p>}<div className="actions modal-footer"><button type="button" className="button secondary" onClick={()=>setOpen(false)} disabled={busy}>{t.close}</button><button id="session-revoke-confirm" className="button danger-button" disabled={busy}>{t.apply}</button></div></form></Modal>
 </section>;
}
