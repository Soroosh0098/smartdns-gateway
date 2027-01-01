import {useEffect,useRef,useState} from 'react';
import {api} from './gateway';
import {Modal} from './components';

export function AdblockPanel({managed,writeDisabled,busy,language,t,onSave,onUnauthorized}) {
 const current=managed?.adblock;
 const [open,setOpen]=useState(false),[enabled,setEnabled]=useState(false),[exceptions,setExceptions]=useState(''),[revision,setRevision]=useState(0),[feedback,setFeedback]=useState('');
 const [host,setHost]=useState(''),[preview,setPreview]=useState(null),[checking,setChecking]=useState(false),[previewError,setPreviewError]=useState(false);
 const request=useRef(null);
 useEffect(()=>()=>request.current?.abort(),[]);
 useEffect(()=>{setPreview(null);setPreviewError(false);request.current?.abort();setChecking(false);},[managed?.revision]);
 if(!current)return <section className="panel"><p>{t.adblockUnavailable}</p></section>;
 function edit(){setEnabled(!!current.enabled);setExceptions((current.exceptions||[]).join('\n'));setRevision(managed.revision);setFeedback('');setOpen(true);}
 async function save(e){
  e.preventDefault();if(writeDisabled||revision!==managed.revision)return;
  const list=[...new Set(exceptions.split(/\r?\n/).map(x=>x.trim()).filter(Boolean))];
  if(list.length>256){setFeedback(t.adblockTooMany);return;}
  if(await onSave({revision,adblock:{enabled,exceptions:list}})){setOpen(false);setFeedback('');}
  else setFeedback(t.adblockFailed);
 }
 async function inspect(e){
  e.preventDefault();request.current?.abort();const ctrl=new AbortController();request.current=ctrl;setPreview(null);setPreviewError(false);setChecking(true);
  try{const data=await api('/api/admin/management/adblock/preview',{method:'POST',body:{hostname:host.trim()},signal:ctrl.signal});if(!ctrl.signal.aborted)setPreview(data);}
  catch(error){if(!ctrl.signal.aborted){if(error.status===401)onUnauthorized();else setPreviewError(true);}}
  finally{if(!ctrl.signal.aborted)setChecking(false);}
 }
 const stats=[['adblockEntries',current.entries],['adblockBlocked',current.blocked],['adblockExceptions',(current.exceptions||[]).length]];
 return <>
  <section className="panel adblock-panel">
   <div className="section-heading"><div><p className="eyebrow">{t.adblockKicker}</p><h3>{t.adblockTitle}</h3><p className="muted">{t.adblockIntro}</p></div><span id="adblock-state" className={'device-status '+(current.enabled?'active':'')}>{current.enabled?t.adblockOn:t.adblockOff}</span></div>
   <div className="adblock-metrics">{stats.map(([label,value])=><article className="metric panel" key={label}><span className="metric-label">{t[label]}</span><strong className="metric-value">{new Intl.NumberFormat(language).format(value||0)}</strong></article>)}</div>
   <p className="muted">{current.available?t.adblockReady:t.adblockUnavailable}</p>
   <p className="muted">{t.adblockLimits}</p>
   <div className="actions"><button id="adblock-edit" type="button" className="button" disabled={writeDisabled} onClick={edit}>{t.adblockConfigure}</button></div>
   <details><summary>{t.adblockListInfo}</summary><p>{t.adblockFeed} <a href="https://github.com/hagezi/dns-blocklists" target="_blank" rel="noreferrer noopener">HaGeZi</a></p>{current.sha256&&<pre dir="ltr" className="share-field">{current.sha256}</pre>}<p>{t.adblockSkipped}: {current.skipped||0}</p><p className="muted">{t.adblockUpdateHelp}</p></details>
  </section>
  <section className="panel"><div className="section-heading"><div><h3>{t.adblockLookup}</h3><p className="muted">{t.adblockLookupHelp}</p></div></div><form onSubmit={inspect}><label htmlFor="adblock-host">{t.ruleDomain}</label><div className="row"><input id="adblock-host" dir="ltr" value={host} onChange={e=>{setHost(e.target.value);setPreview(null);}} maxLength={253} required autoComplete="off" placeholder="ads.example.org"/><button id="adblock-preview" className="button secondary" disabled={checking||busy}>{checking?t.busy:t.previewButton}</button></div></form>{previewError&&<p role="status" className="warn">{t.previewFailed}</p>}{preview&&<div id="adblock-result" className="one-time"><strong>{preview.wouldBlock?t.adblockWouldBlock:t.adblockWouldAllow}</strong><p dir="ltr">{preview.hostname}</p><ul><li>{preview.listed?t.adblockListed:t.adblockNotListed}</li><li>{preview.excepted?t.adblockExcepted:t.adblockNotExcepted}</li><li>{preview.policyOverride?t.adblockManualPriority:t.adblockDefaultRoute}</li><li>{preview.enabled?t.adblockOn:t.adblockOff}</li></ul></div>}</section>
  <Modal id="adblock-modal" open={open} title={t.adblockConfigure} description={t.adblockGlobal} onClose={()=>setOpen(false)} closeLabel={t.close} busy={busy}>
   <form onSubmit={save}><fieldset className="segmented"><legend>{t.adblockTitle}</legend><label><input id="adblock-off" name="adblock-enabled" type="radio" checked={!enabled} onChange={()=>setEnabled(false)}/>{t.adblockOff}</label><label><input id="adblock-on" name="adblock-enabled" type="radio" checked={enabled} onChange={()=>setEnabled(true)} disabled={!current.available}/>{t.adblockOn}</label></fieldset><label htmlFor="adblock-exceptions">{t.adblockExceptions}</label><p className="muted">{t.adblockExceptionHelp}</p><textarea id="adblock-exceptions" rows={6} value={exceptions} onChange={e=>setExceptions(e.target.value)} dir="ltr" spellCheck={false} maxLength={65536} placeholder="example.org"/>{feedback&&<p role="alert" className="warn">{feedback}</p>}{revision!==managed.revision&&<p className="warn">{t.stale}</p>}<div className="actions modal-footer"><button type="button" className="button secondary" onClick={()=>setOpen(false)} disabled={busy}>{t.close}</button><button id="adblock-save" className="button" disabled={writeDisabled||revision!==managed.revision||(enabled&&!current.available)}>{t.save}</button></div></form>
  </Modal>
 </>;
}
