import {useCallback,useEffect,useRef,useState} from 'react';
import {api} from './gateway';
import {Modal,Toast} from './components';

function useWorker(path,onUnauthorized){
 const [data,setData]=useState(null),[error,setError]=useState(false),[busy,setBusy]=useState(false),[notice,setNotice]=useState('');
 const abort=useRef(null),unauth=useRef(onUnauthorized);
 unauth.current=onUnauthorized;
 const load=useCallback(async()=>{
  abort.current?.abort();const ctrl=new AbortController();abort.current=ctrl;
  try{const current=await api('/api/admin/dashboard/'+path,{signal:ctrl.signal});if(!ctrl.signal.aborted){setData(current);setError(false);}}
  catch(e){if(!ctrl.signal.aborted){if(e.status===401)unauth.current?.();else setError(true);}}
 },[path]);
 useEffect(()=>{load();const timer=setInterval(()=>{if(!document.hidden)load();},3000);return()=>{clearInterval(timer);abort.current?.abort();};},[load]);
 async function submit(payload){
  if(busy)return false;setBusy(true);setNotice('');
  try{await api('/api/admin/dashboard/'+path,{method:'POST',body:payload});setNotice('queued');await load();return true;}
  catch(e){if(e.status===401)unauth.current?.();else setNotice(e.status===409?'stale':'failed');return false;}
  finally{setBusy(false);}
 }
 return {data,error,busy,notice,load,submit};
}
function WorkerStatus({worker,t,error,notice,id}){
 return <div className="controller-status">
  <span className={'device-status '+(worker?.online?'active':'')}>{worker?.online?t.ctrlOnline:t.ctrlOffline}</span>
  {worker?.pending&&<span className="badge" role="status">{t.ctrlPending}</span>}
  {error&&<p className="warn">{t.ctrlUnavailable}</p>}
  {notice&&(notice!=='queued'||worker?.pending||!worker?.last)&&<p role="status">{t['ctrl_'+notice]}</p>}
  {worker?.last&&<div className={'inset '+(worker.last.ok?'':'warn')} id={id}><strong>{worker.last.ok?t.ctrlSuccess:t.ctrlFailure}</strong><p>{worker.last.message}</p><small>{new Date(worker.last.at).toLocaleString()}</small></div>}
 </div>;
}
export function DashboardGatewayControl({managed,t,language,onUnauthorized}){
 const w=useWorker('gateway',onUnauthorized),settings=w.data?.settings;
 const [open,setOpen]=useState(false),[draft,setDraft]=useState(null),[error,setError]=useState(''),[target,setTarget]=useState('');
 const cert=useRef(null),key=useRef(null);
 const disabled=!managed?.writeEnabled||w.busy||!w.data?.worker?.online||w.data?.worker?.pending;
 function edit(){if(!settings)return;if(cert.current)cert.current.value='';if(key.current)key.current.value='';setDraft({...settings,aliases:(settings.aliases||[]).join('\n'),upstreams:settings.upstreams||''});setError('');setOpen(true);}
 function change(k,v){setDraft(old=>({...old,[k]:v}));}
 async function save(e){
  e.preventDefault();if(!draft||disabled)return;setError('');
  let certificate='',privateKey='';
  try{
   const cf=cert.current?.files?.[0],kf=key.current?.files?.[0];
   if(!!cf!==!!kf||cf?.size>131072||kf?.size>65536){setError(t.ctrlCertPair);return;}
   if(cf){certificate=await cf.text();privateKey=await kf.text();}
   const v={...draft,hostname:draft.hostname.trim(),address:draft.address.trim(),addressIPv6:draft.addressIPv6.trim(),aliases:[...new Set(draft.aliases.split(/[,\n]/).map(s=>s.trim()).filter(Boolean))],upstreams:draft.upstreams.split(/[,\n]/).map(s=>s.trim()).filter(Boolean).join(','),leaseSeconds:Number(draft.leaseSeconds),cacheSize:Number(draft.cacheSize),cacheTtlSeconds:Number(draft.cacheTtlSeconds)};
   if(!/^[a-z0-9.-]+$/.test(v.hostname)||!Number.isSafeInteger(v.leaseSeconds)||!Number.isSafeInteger(v.cacheSize)||!Number.isSafeInteger(v.cacheTtlSeconds)){setError(t.ctrlInvalid);return;}
   if(await w.submit({action:'apply-gateway',revision:managed.revision,gateway:v,...(certificate?{certificate,privateKey}:{})})){setTarget(v.hostname);setOpen(false);}
  }catch{setError(t.ctrlInvalid);}
  finally{if(cert.current)cert.current.value='';if(key.current)key.current.value='';}
 }
 return <section className="panel" id="gateway-controls"><div className="section-heading"><div><h3>{t.ctrlGatewayTitle}</h3><p className="muted">{t.ctrlGatewayDetail}</p></div><button id="gateway-edit" className="button" disabled={disabled||!settings} onClick={edit}>{t.ctrlEdit}</button></div>
  {settings&&<dl className="settings-list"><div><dt>{t.ctrlGeneration}</dt><dd>{settings.generation}</dd></div><div><dt>{t.ctrlLeaseSeconds}</dt><dd>{settings.leaseSeconds}</dd></div><div><dt>{t.ctrlCacheSize}</dt><dd>{settings.cacheSize}</dd></div><div><dt>{t.ctrlCacheTTL}</dt><dd>{settings.cacheTtlSeconds}</dd></div><div><dt>{t.ctrlUpstreams}</dt><dd dir="ltr" className="wrap-long">{settings.upstreams}</dd></div></dl>}
  <WorkerStatus id="gateway-controller-result" worker={w.data?.worker} t={t} error={w.error} notice={w.notice}/>
  {target&&<p className="muted">{t.ctrlReauth} <a href={'https://'+target+'/admin.html'}>{target}</a></p>}
  <button type="button" className="button secondary small-button" onClick={w.load}>{t.refresh}</button>
  <Modal id="gateway-edit-modal" open={open} title={t.ctrlGatewayTitle} description={t.ctrlGatewayConfirm} onClose={()=>{if(cert.current)cert.current.value='';if(key.current)key.current.value='';setOpen(false);}} closeLabel={t.close} busy={w.busy}>
   {draft&&<form onSubmit={save} className="dashboard-form">
    <h3>{t.ctrlNetwork}</h3><label htmlFor="ctrl-host">{t.gatewayHostname}</label><input id="ctrl-host" required maxLength={253} value={draft.hostname} onChange={e=>change('hostname',e.target.value)} dir="ltr" autoComplete="off"/>
    <div className="filter-grid"><div><label htmlFor="ctrl-ip">{t.gatewayAddress}</label><input id="ctrl-ip" required value={draft.address} onChange={e=>change('address',e.target.value)} dir="ltr" maxLength={15}/></div><div><label htmlFor="ctrl-ip6">{t.ipv6Address}</label><input id="ctrl-ip6" value={draft.addressIPv6||''} onChange={e=>change('addressIPv6',e.target.value)} dir="ltr" maxLength={45}/></div></div>
    <label htmlFor="ctrl-aliases">{t.aliasesLabel}</label><textarea id="ctrl-aliases" rows={3} value={draft.aliases} onChange={e=>change('aliases',e.target.value)} dir="ltr" spellCheck={false}/><p className="muted">{t.ctrlAddressHelp}</p>
    <h3>{t.certificateManagement}</h3><fieldset className="segmented"><legend>{t.certificateMode}</legend><label><input id="ctrl-auto" type="radio" name="certificate-mode" checked={draft.certificateMode==='automatic'} onChange={()=>change('certificateMode','automatic')}/>{t.mode_automatic}</label><label><input id="ctrl-custom" type="radio" name="certificate-mode" checked={draft.certificateMode==='custom'} onChange={()=>change('certificateMode','custom')}/>{t.mode_custom}</label></fieldset>
    {draft.certificateMode==='custom'&&<><label htmlFor="ctrl-cert">{t.ctrlCertificateFile}</label><input id="ctrl-cert" type="file" accept=".pem,.crt,.cer" ref={cert}/><label htmlFor="ctrl-key">{t.ctrlPrivateKeyFile}</label><input id="ctrl-key" type="file" accept=".pem,.key" ref={key}/><p className="muted">{t.ctrlCertHelp}</p></>}
    <h3>{t.ctrlResolver}</h3><div className="filter-grid"><div><label htmlFor="ctrl-lease">{t.ctrlLeaseSeconds}</label><input id="ctrl-lease" type="number" min={60} max={86400} step={1} required value={draft.leaseSeconds} onChange={e=>change('leaseSeconds',e.target.value)}/></div><div><label htmlFor="ctrl-cache">{t.ctrlCacheSize}</label><input id="ctrl-cache" type="number" min={0} max={4096} required value={draft.cacheSize} onChange={e=>change('cacheSize',e.target.value)}/></div><div><label htmlFor="ctrl-cache-ttl">{t.ctrlCacheTTL}</label><input id="ctrl-cache-ttl" type="number" min={1} max={3600} required value={draft.cacheTtlSeconds} onChange={e=>change('cacheTtlSeconds',e.target.value)}/></div></div>
    <label htmlFor="ctrl-upstreams">{t.ctrlUpstreams}</label><textarea id="ctrl-upstreams" rows={3} dir="ltr" value={draft.upstreams} onChange={e=>change('upstreams',e.target.value)} required spellCheck={false}/><div className="actions"><button type="button" className="button secondary small-button" onClick={()=>change('upstreams','tls://1.1.1.1:853#one.one.one.one,tls://8.8.8.8:853#dns.google')}>Cloudflare + Google · DoT</button><button type="button" className="button secondary small-button" onClick={()=>change('upstreams','tls://9.9.9.9:853#dns.quad9.net')}>Quad9 · DoT</button></div><p className="muted">{t.ctrlUpstreamHelp}</p>
    <p className="warn">{t.ctrlGatewayConfirm}</p>{error&&<p role="alert" className="warn">{error}</p>}
    <div className="actions modal-footer"><button type="button" className="button secondary" onClick={()=>setOpen(false)} disabled={w.busy}>{t.close}</button><button id="gateway-apply" className="button" disabled={disabled||draft.generation!==settings?.generation}>{t.ctrlApply}</button></div>
   </form>}
  </Modal>
 </section>;
}

export function DashboardOperations({managed,t,language,onUnauthorized,onRefresh}){
 const backup=useWorker('backup',onUnauthorized),gateway=useWorker('gateway',onUnauthorized),status=backup.data?.backup;
 const [modal,setModal]=useState(null),[settings,setSettings]=useState(null),[busy,setBusy]=useState(false),[feedback,setFeedback]=useState(''),[archive,setArchive]=useState(null);
 const upload=useRef(null);
 // Store selected preview ID when it appears; apply only against that exact result.
 const preview=backup.data?.worker?.last?.action==='restore-preview'&&backup.data.worker.last.ok?backup.data.worker.last:null;
 const disabled=!managed?.writeEnabled||busy||backup.busy||!backup.data?.worker?.online||backup.data?.worker?.pending;
 const gatewayDisabled=!managed?.writeEnabled||busy||gateway.busy||!gateway.data?.worker?.online||gateway.data?.worker?.pending;
 function start(action,a=null){setModal(action);setArchive(a);setFeedback('');if(action==='backup-settings')setSettings({...status.settings});}
 async function submit(job){return backup.submit({revision:managed.revision,...job});}
 async function confirm(e){
  e.preventDefault();setBusy(true);setFeedback('');
  try{
   if(modal==='cache'||modal==='adblock-refresh'){
    const result=await api('/api/admin/dashboard/'+modal,{method:'POST',body:{confirm:true}});setFeedback(modal==='cache'?t.ctrlCacheCleared+' '+result.cleared:t.ctrlListUpdated+' '+result.entries);onRefresh?.();setModal(null);return;
   }
   if(modal==='restart'){if(await gateway.submit({revision:managed.revision,action:'restart'}))setModal(null);return;}
   if(modal==='restore-apply'){
    if(!preview||preview.info.targetRevision!==managed.revision)throw Error('stale preview');
    await api('/api/admin/dashboard/restore',{method:'POST',body:{jobId:preview.id,revision:managed.revision,confirm:true}});setFeedback(t.ctrlRestoreDone);setModal(null);await backup.load();onRefresh?.();return;
   }
   if(modal==='backup-upload'){
    const file=upload.current?.files?.[0];if(!file||file.size>524416){setFeedback(t.ctrlArchiveInvalid);return;}
    const bytes=new Uint8Array(await file.arrayBuffer());let binary='';for(let i=0;i<bytes.length;i+=8192)binary+=String.fromCharCode(...bytes.subarray(i,i+8192));
    if(await submit({action:modal,upload:btoa(binary)}))setModal(null);if(upload.current)upload.current.value='';return;
   }
   if(modal==='backup-settings'){if(await submit({action:modal,backup:{enabled:!!settings.enabled,intervalHours:Number(settings.intervalHours),retain:Number(settings.retain)}}))setModal(null);return;}
   if(await submit({action:modal,...(archive?{archive:archive.name}:{})}))setModal(null);
  }catch(err){if(err.status===401)onUnauthorized?.();else setFeedback(t.ctrl_failed);}
  finally{setBusy(false);}
 }
 const titles={'host-backup':t.hostBackupNow,'host-verify':t.hostBackupVerify,'backup-now':t.ctrlBackupNow,'backup-settings':t.ctrlSchedule,'backup-upload':t.ctrlUpload,'backup-verify':t.ctrlVerify,'backup-delete':t.ctrlDelete,'restore-preview':t.ctrlPreviewRestore,'restore-apply':t.ctrlApplyRestore,'cache':t.ctrlClearCache,'restart':t.ctrlRestart,'adblock-refresh':t.ctrlRefreshList};
 return <>
 <section className="panel"><div className="section-heading"><div><h3>{t.ctrlRuntimeActions}</h3><p className="muted">{t.ctrlRuntimeDetail}</p></div></div><div className="actions"><button id="ops-cache-clear" type="button" className="button secondary" disabled={!managed?.writeEnabled||busy} onClick={()=>start('cache')}>{t.ctrlClearCache}</button><button id="ops-restart" type="button" className="button secondary" disabled={gatewayDisabled} onClick={()=>start('restart')}>{t.ctrlRestart}</button><button id="ops-adblock-update" type="button" className="button secondary" disabled={!managed?.writeEnabled||busy} onClick={()=>start('adblock-refresh')}>{t.ctrlRefreshList}</button></div><WorkerStatus worker={gateway.data?.worker} t={t} error={gateway.error} notice={gateway.notice}/></section>
 <section className="panel" id="dashboard-recovery"><div className="section-heading"><div><h3>{t.recoveryTitle}</h3><p className="muted">{t.ctrlRecoveryDetail}</p></div><button id="backup-now" type="button" className="button" disabled={disabled||!status?.available} onClick={()=>start('backup-now')}>{t.ctrlBackupNow}</button></div>
  <p className="muted">{t.recoverySafety}</p><WorkerStatus worker={backup.data?.worker} t={t} error={backup.error} notice={backup.notice}/>
  {status&&<><h3>{t.ctrlSchedule}</h3><dl className="settings-list"><div><dt>{t.ctrlBackupEnabled}</dt><dd>{status.settings.enabled?t.adblockOn:t.adblockOff}</dd></div><div><dt>{t.ctrlInterval}</dt><dd>{status.settings.intervalHours}</dd></div><div><dt>{t.ctrlRetain}</dt><dd>{status.settings.retain}</dd></div><div><dt>{t.ctrlNextBackup}</dt><dd>{status.next?new Date(status.next).toLocaleString(language):'—'}</dd></div></dl>{status.error&&<p className="warn">{status.error}</p>}</>}
  <div className="actions"><button id="backup-settings" type="button" className="button secondary" disabled={disabled||!status} onClick={()=>start('backup-settings')}>{t.ctrlSchedule}</button><button id="backup-upload" type="button" className="button secondary" disabled={disabled||!status?.available} onClick={()=>start('backup-upload')}>{t.ctrlUpload}</button><button type="button" className="button secondary" onClick={backup.load}>{t.refresh}</button></div>
  <div className="inset"><h3>{t.hostRecoveryTitle}</h3><p className="muted">{t.hostRecoveryDetail}</p>{status?.hostBundle&&<p id="host-bundle-info">{new Date(status.hostBundle.at).toLocaleString(language)} · #{status.hostBundle.revision} · {Math.round(status.hostBundle.bytes/1024)} KiB</p>}<div className="actions"><button id="backup-host" type="button" className="button secondary" disabled={disabled||!status?.hostRecoveryEnabled} onClick={()=>start('host-backup')}>{t.hostBackupNow}</button>{status?.hostBundle&&<><a className="button secondary" href="/api/admin/dashboard/host-download">{t.ctrlDownload}</a><button type="button" className="button secondary" disabled={disabled} onClick={()=>start('host-verify')}>{t.hostBackupVerify}</button></>}</div></div>
  {status?.invalidArchives>0&&<p className="warn" role="status">{t.invalidArchives}: {status.invalidArchives}</p>}
  <h3>{t.ctrlArchives}</h3><p className="muted">{t.ctrlArchiveHelp}</p><div className="table-wrap"><table><thead><tr><th>{t.ctrlArchiveDate}</th><th>{t.revision}</th><th>{t.ctrlArchiveSize}</th><th>{t.actions}</th></tr></thead><tbody id="backup-rows">{(status?.archives||[]).map(a=><tr key={a.name}><td>{new Date(a.at).toLocaleString(language)}<small className="muted wrap-long" dir="ltr">{a.name.split('-')[0]}</small></td><td dir="ltr">#{a.revision}</td><td dir="ltr">{Math.round(a.bytes/1024)} KiB</td><td><div className="actions client-actions"><a className="button secondary small-button" href={'/api/admin/dashboard/download?archive='+encodeURIComponent(a.name)}>{t.ctrlDownload}</a><button type="button" data-backup-action="verify" className="button secondary small-button" disabled={disabled} onClick={()=>start('backup-verify',a)}>{t.ctrlVerify}</button><button type="button" data-backup-action="restore" className="button secondary small-button" disabled={disabled} onClick={()=>start('restore-preview',a)}>{t.ctrlPreviewRestore}</button><button type="button" data-backup-action="delete" className="button secondary small-button danger-text" disabled={disabled||(status.archives.length<2)} onClick={()=>start('backup-delete',a)}>{t.ctrlDelete}</button></div></td></tr>)}{!status?.archives?.length&&<tr><td colSpan={4}>{t.ctrlNoArchives}</td></tr>}</tbody></table></div>
  {preview?.info&&<div id="restore-candidate" className="inset"><h3>{t.ctrlPreviewRestore}</h3><p>{t.ctrlRestoreSummary}: #{preview.info.sourceRevision} → #{preview.info.targetRevision}</p><p>{t.ctrlRoutingCount}: {preview.info.currentRules} → {preview.info.restoredRules} · {t.ctrlCurrentClients}: {preview.info.currentClients}</p><p className="muted">{t.ctrlSafetyBackup}: {preview.info.safetyArchive}</p><button id="restore-apply" type="button" className="button" disabled={disabled||preview.info.targetRevision!==managed.revision} onClick={()=>start('restore-apply')}>{t.ctrlApplyRestore}</button></div>}
 </section>
 <Modal id="operations-modal" open={!!modal} title={titles[modal]||t.confirmTitle} description={modal==='host-backup'?t.hostBackupConfirm:modal==='restore-apply'?t.ctrlRestoreConfirm:modal==='backup-delete'?t.ctrlDeleteConfirm:modal==='restart'?t.ctrlRestartConfirm:modal==='adblock-refresh'?t.ctrlAdblockConfirm:t.ctrlOperationConfirm} onClose={()=>setModal(null)} closeLabel={t.close} busy={busy}>
  <form onSubmit={confirm}>{archive&&<p className="wrap-long" dir="ltr">{archive.name}</p>}
   {modal==='backup-settings'&&settings&&<><label className="check-label"><input id="schedule-enabled" type="checkbox" checked={settings.enabled} onChange={e=>setSettings({...settings,enabled:e.target.checked})}/>{t.ctrlBackupEnabled}</label><label htmlFor="schedule-hours">{t.ctrlInterval}</label><input id="schedule-hours" type="number" min={1} max={168} value={settings.intervalHours} required onChange={e=>setSettings({...settings,intervalHours:e.target.value})}/><label htmlFor="schedule-retain">{t.ctrlRetain}</label><input id="schedule-retain" type="number" min={2} max={90} required value={settings.retain} onChange={e=>setSettings({...settings,retain:e.target.value})}/><p className="muted">{t.ctrlRetentionHelp}</p></>}
   {modal==='backup-upload'&&<><label htmlFor="archive-upload">{t.ctrlArchiveFile}</label><input id="archive-upload" type="file" accept=".sdbackup" ref={upload} required/><p className="muted">{t.ctrlUploadHelp}</p></>}
   {modal&&feedback&&<p role="status" className="warn">{feedback}</p>}
   <div className="actions modal-footer"><button type="button" className="button secondary" disabled={busy} onClick={()=>setModal(null)}>{t.close}</button><button id="ops-confirm" className={'button '+(modal==='backup-delete'?'danger-button':'')} disabled={busy||backup.busy||gateway.busy}>{t.apply}</button></div>
  </form>
 </Modal>
 <Toast text={!modal?feedback:''} kind="info" dismiss={t.close}/>
 </>;
}
