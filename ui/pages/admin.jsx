import Head from 'next/head';
import { useCallback, useEffect, useRef, useState } from 'react';
import { api } from '../lib/gateway';
import { CopyButton, Header, useLanguage } from '../lib/components';
import { adminTranslations } from '../lib/translations';

const emptyDraft = { domains: '', directHosts: '', revision: null, dirty: false };
function savedDraft(managed) {
  return managed ? { domains: managed.domains.join('\n'), directHosts: managed.directHosts.join('\n'), revision: managed.revision, dirty: false } : { ...emptyDraft };
}
function splitRules(value) { return value.split(/\r?\n/).map(x => x.trim()).filter(Boolean); }

function Metrics({ status, language, t }) {
  const num = n => new Intl.NumberFormat(language).format(n);
  const duration = seconds => { const h = Math.floor(seconds/3600), m = Math.floor((seconds%3600)/60); return language==='fa' ? num(h)+' ساعت '+num(m)+' دقیقه' : num(h)+'h '+num(m)+'m'; };
  const total = status.cache.hits + status.cache.misses;
  const hit = status.cache.capacity===0 ? t.disabled : total ? num(Math.round(status.cache.hits/total*100))+'%' : '0%';
  const metrics = [['networks',num(status.activeNetworks)],['relays',num(status.activeRelays)],['queries',num(status.queries)],['upstream',status.upstreamMode==='tcp-tls'?'DoT':'UDP/TCP'],['success',num(status.upstreamSuccesses)],['failed',num(status.upstreamFailures)],['hits',hit],['entries',num(status.cache.entries)+' / '+num(status.cache.capacity)],['rules',num(status.domainRules)],['uptime',duration(status.uptime)]];
  for (const [label,key] of [['httpLimited','httpRateLimited'],['probeLimited','probeRateLimited'],['activationLimited','activationRateLimited']]) if(typeof status[key]==='number') metrics.push([label,num(status[key])]);
  return <section className="metrics" id="metrics" aria-label={t.status}>{metrics.map(([k,v])=><article className="panel metric" key={k}><span className="metric-label">{t[k]}</span><strong className="metric-value" dir="ltr">{v}</strong></article>)}</section>;
}
function Devices({ status, managed, language, t }) {
  const num = n => new Intl.NumberFormat(language).format(n);
  const duration = seconds => { const h=Math.floor(seconds/3600),m=Math.floor((seconds%3600)/60);return language==='fa'?num(h)+' ساعت '+num(m)+' دقیقه':num(h)+'h '+num(m)+'m'; };
  return <section className="panel"><div className="section-heading"><div><h2>{t.devices}</h2><p id="deviceMode" className="muted">{t[status.deviceMode?'managed':'legacy']}</p></div><span className="badge">{num(status.devices.length)}</span></div>
    <div className="table-wrap"><table><thead><tr><th scope="col">{t.device}</th><th scope="col">{t.status}</th><th scope="col">{t.expires}</th></tr></thead><tbody id="deviceRows">{status.devices.length ? status.devices.map(d=><tr key={d.id}><td dir="ltr">{d.id}</td><td><span className={'device-status '+(d.active?'active':'')}>{t[d.active?'active':'inactive']}</span></td><td>{d.active?duration(d.expiresIn):'—'}</td></tr>):<tr><td colSpan={3}>{t.none}</td></tr>}</tbody></table></div>
    {!managed && <p className="muted" id="operatorHint">{t.operator}</p>}
  </section>;
}
export default function Admin() {
  const [language,toggle] = useLanguage();
  const t = adminTranslations[language];
  const [status,setStatus] = useState(null), [managed,setManaged] = useState(null);
  const [draft,setDraft] = useState(emptyDraft), [codes,setCodes] = useState(null);
  const [busy,setBusy] = useState(false), [conflicted,setConflicted] = useState(false);
  const [message,setMessage] = useState(''), [manageMessage,setManageMessage] = useState('');
  const [updated,setUpdated] = useState(null);
  const [deviceId,setDeviceId] = useState(''), [deviceAction,setDeviceAction] = useState('add');
  // The bearer exists only in a ref in this page, not cookies/storage/URL/HTML.
  const tokenRef = useRef(''), operation = useRef(null);
  const disconnect = useCallback(() => {
    operation.current?.abort(); operation.current = null; tokenRef.current='';
    setStatus(null); setManaged(null); setDraft({...emptyDraft}); setCodes(null); setBusy(false); setConflicted(false);
    setDeviceId(''); setDeviceAction('add'); setMessage(''); setManageMessage(''); setUpdated(null);
  }, []);
  useEffect(()=>{
    const onPageShow = event => { if (event.persisted) disconnect(); };
    window.addEventListener('pagehide',disconnect);
    window.addEventListener('pageshow',onPageShow);
    return ()=>{window.removeEventListener('pagehide',disconnect);window.removeEventListener('pageshow',onPageShow);operation.current?.abort();operation.current=null;tokenRef.current='';};
  },[disconnect]);
  function begin() {
    if(operation.current) return null;
    const ctrl = new AbortController(); operation.current=ctrl;setBusy(true);return ctrl;
  }
  function finish(ctrl) { if(operation.current===ctrl){operation.current=null;setBusy(false);} }
  function current(ctrl) { return operation.current===ctrl && !ctrl.signal.aborted; }
  async function snapshot(ctrl,{resetDraft=false}={}) {
    const token=tokenRef.current;
    const nextStatus=await api('/api/admin/status',{token,signal:ctrl.signal});
    if(!nextStatus.cache || !Array.isArray(nextStatus.devices)) throw Error('status');
    let nextManaged=null;
    try {
      nextManaged=await api('/api/admin/management',{token,signal:ctrl.signal});
      if(!Array.isArray(nextManaged.domains)||!Array.isArray(nextManaged.directHosts)||!Array.isArray(nextManaged.audit)||!Number.isSafeInteger(nextManaged.revision))throw Error('management');
    }catch(error){if(error.status!==404)throw error;}
    if(!current(ctrl))return;
    setStatus(nextStatus);setManaged(nextManaged);setUpdated(new Date());setConflicted(false);
    setDraft(old=>!nextManaged||resetDraft||!old.dirty?savedDraft(nextManaged):old);
    if(!nextManaged){setManageMessage('');setCodes(null);}
    setMessage('');
  }
  async function login(event) {
    event.preventDefault();
    const input=event.currentTarget.elements.secret; const code=input.value.trim();input.value='';
    if(!/^[a-f0-9]{64}$/.test(code)){setMessage('bad');return;}
    const ctrl=begin();if(!ctrl)return;
    tokenRef.current=code;setMessage('');
    try{await snapshot(ctrl);}
    catch{if(current(ctrl)){disconnect();setMessage('bad');}}
    finally{finish(ctrl);}
  }
  async function refresh() {
    if(!tokenRef.current)return;const ctrl=begin();if(!ctrl)return;setManageMessage('');
    try{await snapshot(ctrl);}
    catch(error){if(current(ctrl)){if(error.status===401){disconnect();setMessage('bad');}else{setConflicted(true);setManageMessage('manageFailed');}}}
    finally{finish(ctrl);}
  }
  async function modify(path,method,payload) {
    if(!managed?.writeEnabled||conflicted)return;
    const ctrl=begin();if(!ctrl)return;setCodes(null);setManageMessage('');
    try{
      const data=await api('/api/admin/management'+path,{token:tokenRef.current,method,body:payload,signal:ctrl.signal});
      if(!current(ctrl))return;
      if(data.revision!==payload.revision+1)throw Error('revision');
      if(path==='/device'&&payload.action!=='revoke'&&!data.codes)throw Error('codes missing');
      if(data.codes){
        if(!/^[a-f0-9]{64}$/.test(data.codes.activation)||!/^[a-f0-9]{64}$/.test(data.codes.doh))throw Error('codes');
        setCodes(data.codes);
      }
      setManageMessage('saved');
      await snapshot(ctrl,{resetDraft:path==='/policy'});
    }catch(error){
      if(current(ctrl)){
        if(error.status===401){disconnect();setMessage('bad');}
        else {setConflicted(true);setManageMessage(error.status===409?'conflict':'manageFailed');}
      }
    }finally{finish(ctrl);}
  }
  const stale=!!managed&&draft.revision!==managed.revision;
  const writeDisabled=busy||conflicted||!managed?.writeEnabled;
  const canSave=!writeDisabled&&!stale;
  const num=n=>new Intl.NumberFormat(language).format(n);
  return <><Head><title>SmartDNS Gateway | Administration</title><meta name="description" content="Private resolver administration."/></Head>
    <main className="shell admin">
      <Header title={t.title} subtitle={t.subtitle} link="/" linkLabel={t.portal} language={language} toggle={toggle}/>
      {!status?<section id="signin" className="panel login-panel"><span className="badge">{t.security}</span><h2>{t.signIn}</h2><p className="muted">{t.signInDetail}</p>
        <form id="login" onSubmit={login}><label htmlFor="secret">{t.code}</label><div className="row"><input id="secret" name="secret" type="password" maxLength={64} autoComplete="off" spellCheck={false} required dir="ltr"/><button className="button" disabled={busy}>{busy?t.busy:t.connect}</button></div></form><p id="message" role="status" className="muted">{message&&t[message]}</p>
      </section>:<div id="dashboard">
        <section className="toolbar"><div className="actions"><span id="version" className="badge" dir="ltr">{status.version}</span><span id="state" className="muted" role="status">{t.updated} {updated&&new Intl.DateTimeFormat(language,{timeStyle:'short'}).format(updated)}</span></div><div className="actions"><button id="refresh" type="button" className="button secondary" disabled={busy} onClick={refresh}>{busy?t.busy:t.refresh}</button><button id="logout" type="button" className="button secondary" onClick={disconnect}>{t.logout}</button></div></section>
        <Metrics status={status} t={t} language={language}/>
        <Devices status={status} managed={managed} t={t} language={language}/>
        {managed&&<section className="panel management" id="management">
          <div className="section-heading"><div><p className="eyebrow">{t.revision} {num(managed.revision)}</p><h2>{t.manageTitle}</h2></div><span id="managedMode" className="badge">{t[managed.writeEnabled?'writeMode':'readOnly']}</span></div>
          <p id="manageMessage" role="status" className="muted">{manageMessage&&t[manageMessage]}{stale&&<span className="warn"> {t.stale}</span>}</p>
          <form id="deviceForm" onSubmit={e=>{e.preventDefault();if(writeDisabled)return;if(deviceAction!=='add'&&!window.confirm(t.confirmRevoke))return;modify('/device','POST',{revision:managed.revision,action:deviceAction,id:deviceId.trim()});}}>
            <label htmlFor="deviceId">{t.idLabel}</label><div className="row"><input id="deviceId" value={deviceId} onChange={e=>setDeviceId(e.target.value)} maxLength={32} pattern="[a-z0-9](?:[a-z0-9_]|-){0,31}" required autoComplete="off" spellCheck={false} disabled={writeDisabled} dir="ltr"/>
              <select id="deviceAction" aria-label={t.device} value={deviceAction} onChange={e=>setDeviceAction(e.target.value)} disabled={writeDisabled}>{['add','rotate','revoke'].map(action=><option key={action} value={action}>{t[action]}</option>)}</select><button id="deviceSubmit" className="button" disabled={writeDisabled}>{t.apply}</button></div>
          </form>
          {codes&&<div id="codeBox" className="one-time"><h3>{t.oneTime}</h3>
            {[['activation',t.activationLabel,'activationCode'],['doh',t.dohLabel,'dohCode']].map(([key,label,id])=><div key={key}><div className="section-heading"><p>{label}</p><CopyButton value={codes[key]} label={t.copy} copied={t.copied} failed={t.copyFailed}/></div><pre id={id} dir="ltr">{codes[key]}</pre></div>)}
            <button type="button" className="button secondary" id="clearCodes" onClick={()=>setCodes(null)}>{t.clear}</button>
          </div>}
          <form id="policyForm" onSubmit={e=>{e.preventDefault();if(!canSave||!window.confirm(t.confirmPolicy))return;modify('/policy','PUT',{revision:draft.revision,domains:splitRules(draft.domains),directHosts:splitRules(draft.directHosts)});}}>
            <label htmlFor="domainRules">{t.domainsLabel}</label><textarea id="domainRules" rows={7} spellCheck={false} dir="ltr" value={draft.domains} disabled={writeDisabled} onChange={e=>setDraft(old=>({...old,domains:e.target.value,dirty:true}))}/>
            <label htmlFor="directRules">{t.directLabel}</label><textarea id="directRules" rows={5} spellCheck={false} dir="ltr" value={draft.directHosts} disabled={writeDisabled} onChange={e=>setDraft(old=>({...old,directHosts:e.target.value,dirty:true}))}/>
            <div className="actions"><button className="button" id="policySubmit" disabled={!canSave}>{t.save}</button><button type="button" className="button secondary" id="resetRules" disabled={busy} onClick={()=>{if(!draft.dirty||window.confirm(t.discard)){setDraft(savedDraft(managed));setManageMessage('');}}}>{t.resetRules}</button></div>
          </form>
          <h3>{t.auditTitle}</h3><p className="muted">{t.auditDetail}</p>
          <ol id="auditEntries" className="audit">{[...managed.audit].reverse().map(event=><li key={event.revision}><span className="audit-revision" dir="ltr">#{event.revision}</span><span>{new Date(event.at).toLocaleString(language)}</span><strong>{t[event.action]||event.action}</strong>{event.deviceId&&<span dir="ltr">{event.deviceId}</span>}</li>)}</ol>
        </section>}
      </div>}
      <footer>{t.privacy} · <a href="/">{t.back}</a></footer>
    </main></>;
}
