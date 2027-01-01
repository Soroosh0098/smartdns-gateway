import {useEffect,useState} from 'react';
import {api} from './gateway';
import {DashboardOperations} from './dashboard-controls';
import {ReleaseCheck} from './release-check';
export function Operations({status,previous,t,language,managed,onUnauthorized,onRefresh}) {
 const [control,setControl]=useState(null);
 useEffect(()=>{const ctrl=new AbortController();if(!managed){setControl(false);return;}api('/api/admin/dashboard/backup',{signal:ctrl.signal}).then(()=>{if(!ctrl.signal.aborted)setControl(true);}).catch(e=>{if(!ctrl.signal.aborted){if(e.status===401)onUnauthorized?.();else setControl(false);}});return()=>ctrl.abort();},[!!managed]);
 const number=n=>new Intl.NumberFormat(language,{maximumFractionDigits:2}).format(n);
 const size=n=>typeof n==='number'?number(n/1048576)+' MiB':'—';
 const elapsed=previous&&status.startedAt===previous.startedAt?(Date.parse(status.sampledAt)-Date.parse(previous.sampledAt))/1000:0;
 const rate=(key)=>elapsed>0&&status[key]>=previous[key]?number((status[key]-previous[key])/elapsed):'—';
 const warnings=[];
 if(status.roamingPersistent&&status.roamingCheckpointFailures>0)warnings.push(t.checkpointWarning);
 if(status.upstreamFailures>0)warnings.push(t.upstreamWarning);
 const fields=[[t.runtimeMemory,size(status.runtimeMemoryBytes)],[t.heapMemory,size(status.heapBytes)],[t.goroutines,typeof status.goroutines==='number'?number(status.goroutines):'—'],[t.queryRate,rate('queries')],[t.failedRate,rate('upstreamFailures')]];
 return <>
  <section className="panel"><div className="section-heading"><h3>{t.operationalSignals}</h3><span className="badge">{t.aggregateOnly}</span></div><p className="muted">{t.signalsDetail}</p>
   <dl className="settings-list">{fields.map(([label,value])=><div key={label}><dt>{label}</dt><dd dir="ltr">{value}</dd></div>)}</dl>
   <p className="muted">{t.rateDetail}</p>
   {warnings.length?<div className="inset warn">{warnings.map(w=><p key={w}>{w}</p>)}</div>:<p className="muted">{t.noCounterWarning}</p>}
  </section>
  <ReleaseCheck status={status} t={t} language={language} onUnauthorized={onUnauthorized}/>
  {control===null?<section className="panel"><p>{t.busy}</p></section>:control===true?<DashboardOperations managed={managed} t={t} language={language} onUnauthorized={onUnauthorized} onRefresh={onRefresh}/>:<section className="panel"><h3>{t.recoveryTitle}</h3><p className="muted">{t.recoveryDetail}</p>
   {managed?<><p>{t.recoveryCommands}</p><pre className="command-block">{'smartdns-gateway recovery-keygen BACKUP.recovery-key\nsmartdns-gateway recovery-seal KEY STATE NEW.sdbackup\nsmartdns-gateway recovery-verify KEY BACKUP.sdbackup\nsmartdns-gateway recovery-prepare KEY BACKUP LATEST_STATE REVISION_FLOOR NEW_STATE'}</pre><p className="muted">{t.recoverySafety}</p><h3 className="upstream-heading">{t.scheduledBackupTitle}</h3><p className="muted">{t.scheduledBackupDetail}</p><pre className="command-block">smartdns-gateway backup-daemon KEY STATE DIRECTORY 24h 14</pre></>:<p className="muted">{t.gatewayManagedOnly}</p>}
  </section>}
 </>;
}
