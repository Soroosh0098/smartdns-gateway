import Head from 'next/head';
import { useCallback, useEffect, useRef, useState } from 'react';
import { api } from '../lib/gateway';
import { CopyButton, Header, useLanguage, GatewayMark, Modal, MultiSelect, Toast, Tutorial } from '../lib/components';
import { adminTranslations } from '../lib/translations';
import { GatewaySettings } from '../lib/gateway-settings';
import { Operations } from '../lib/operations';
import { Reliability } from '../lib/reliability';

const ruleKinds={domains:'relaySuffix',relayHosts:'relayExact',directHosts:'directExact',directSuffixes:'directSuffix',denyHosts:'denyExact',denySuffixes:'denySuffix'};
const ruleKeys=Object.keys(ruleKinds);
const emptyDraft={...Object.fromEntries(ruleKeys.map(key=>[key,''])),revision:null,dirty:false};
function policyPayload(draft){return Object.fromEntries(ruleKeys.map(key=>[key,splitRules(draft[key]||'')]));}
const emptyAccess = {id:'',label:'',disabled:false,leaseMinutes:0,staticIp:'',staticExpiry:'',revision:null};
function accessDraftFor(managed,id){
 if(!managed||!id||!managed.devices.includes(id))return {...emptyAccess};
 const p=managed.access?.find(x=>x.id===id)||{};const until=p.staticUntil?new Date(p.staticUntil*1000):null;
 const local=until?new Date(until.getTime()-until.getTimezoneOffset()*60000).toISOString().slice(0,16):'';
 return {id,label:p.label||'',disabled:!!p.disabled,leaseMinutes:(p.leaseSeconds||0)/60,staticIp:p.staticIp||'',staticExpiry:local,revision:managed.revision};
}
function savedDraft(managed) {
  return managed ? {...Object.fromEntries(ruleKeys.map(key=>[key,(managed[key]||[]).join('\n')])),revision:managed.revision,dirty:false} : {...emptyDraft};
}
function splitRules(value) { return value.split(/\r?\n/).map(x => x.trim()).filter(Boolean); }

function Metrics({ status, language, t, diagnostics=false }) {
  const num = n => new Intl.NumberFormat(language).format(n);
  const duration = seconds => { const h = Math.floor(seconds/3600), m = Math.floor((seconds%3600)/60); return language==='fa' ? num(h)+' ساعت '+num(m)+' دقیقه' : num(h)+'h '+num(m)+'m'; };
  const total = status.cache.hits + status.cache.misses;
  const hit = status.cache.capacity===0 ? t.disabled : total ? num(Math.round(status.cache.hits/total*100))+'%' : '0%';
  const metrics = [['networks',num(status.activeNetworks)],['relays',num(status.activeRelays)],['queries',num(status.queries)],['upstream',status.upstreamMode==='tcp-tls'?'DoT':'UDP/TCP'],['success',num(status.upstreamSuccesses)],['failed',num(status.upstreamFailures)],['hits',hit],['entries',num(status.cache.entries)+' / '+num(status.cache.capacity)],['rules',num(status.domainRules)],['uptime',duration(status.uptime)]];
  for (const [label,key] of [['httpLimited','httpRateLimited'],['probeLimited','probeRateLimited'],['activationLimited','activationRateLimited'],['restoredLeases','roamingRestored'],['checkpointFailures','roamingCheckpointFailures'],['policyRules','policyRules'],['denyRules','denyRules']]) if(typeof status[key]==='number') metrics.push([label,num(status[key])]);
  const overviewKeys=['networks','relays','queries','uptime'];
  const visible=metrics.filter(([k])=>diagnostics?!overviewKeys.includes(k):overviewKeys.includes(k));
  return <section className="metrics" id={diagnostics?'diagnostics-metrics':'metrics'} aria-label={t.status}>{visible.map(([k,v])=><article className="panel metric" key={k}><span className="metric-label">{t[k]}</span><strong className="metric-value" dir="ltr">{v}</strong></article>)}</section>;
}
function Devices({ status, managed, language, t, onSelect, writeDisabled, search, onSearch }) {
  const filtered=status.devices.filter(d=>[d.id,d.label||''].join(' ').toLowerCase().includes(search.trim().toLowerCase()));
  const num = n => new Intl.NumberFormat(language).format(n);
  const duration = seconds => { const h=Math.floor(seconds/3600),m=Math.floor((seconds%3600)/60);return language==='fa'?num(h)+' ساعت '+num(m)+' دقیقه':num(h)+'h '+num(m)+'m'; };
  return <section className="panel"><div className="section-heading"><div><h2>{t.devices}</h2><p id="deviceMode" className="muted">{t[status.deviceMode?'managed':'legacy']}</p></div><span className="badge">{num(status.devices.length)}</span></div>
    <label htmlFor="device-search">{t.searchDevices}</label><input id="device-search" className="table-search" value={search} onChange={e=>onSearch(e.target.value)} placeholder={t.searchDevices}/><div className="table-wrap"><table><thead><tr><th scope="col">{t.device}</th><th scope="col">{t.status}</th><th scope="col">{t.expires}</th>{managed&&<th scope="col">{t.actions}</th>}</tr></thead><tbody id="deviceRows">{filtered.length ? filtered.map(d=><tr key={d.id}><td><span dir="ltr">{d.id}</span>{d.label&&<div className="muted">{d.label}</div>}</td><td><span className={'device-status '+(d.active?'active':'')}>{t[d.disabled?'disabled':d.active?'active':'inactive']}</span>{d.staticActive&&<span className="badge">{t.staticAccess}</span>}{d.roamingActive&&<span className="badge">{t.roamingAccess}</span>}</td><td>{d.permanent?t.permanent:d.active?duration(d.expiresIn):'—'}</td>{managed&&<td><button className="button secondary" type="button" disabled={writeDisabled} onClick={()=>onSelect(d.id)}>{t.selectDevice}</button></td>}</tr>):<tr><td colSpan={managed?4:3}>{search?t.noMatches:t.none}</td></tr>}</tbody></table></div>
    {!managed && <p className="muted" id="operatorHint">{t.operator}</p>}
  </section>;
}
export default function Admin() {
  const [language,toggle] = useLanguage();
  const t = adminTranslations[language];
  const [section,setSection]=useState('overview');
  const [samples,setSamples]=useState([]),[liveSampling,setLiveSampling]=useState(false);
  const [deviceModal,setDeviceModal]=useState(false),[ruleModal,setRuleModal]=useState(false),[deviceSearch,setDeviceSearch]=useState(''),[accessSearch,setAccessSearch]=useState(''),[showSecret,setShowSecret]=useState(false);
  const sectionsReady=useRef(false);
  const [status,setStatus] = useState(null), [managed,setManaged] = useState(null);
  const [previousStatus,setPreviousStatus]=useState(null);const lastStatus=useRef(null);
  const [draft,setDraft] = useState(emptyDraft), [codes,setCodes] = useState(null);
  const [busy,setBusy] = useState(false), [conflicted,setConflicted] = useState(false);
  const [message,setMessage] = useState(''), [manageMessage,setManageMessage] = useState('');
  const [updated,setUpdated] = useState(null);
  const [deviceId,setDeviceId] = useState(''), [deviceAction,setDeviceAction] = useState('add');
  const operation = useRef(null);
  const [logoutPending,setLogoutPending]=useState(false);
  const [accessDraft,setAccessDraft]=useState(emptyAccess);
  const [ruleType,setRuleType]=useState('domains'),[ruleValue,setRuleValue]=useState(''),[ruleSearch,setRuleSearch]=useState(''),[ruleFeedback,setRuleFeedback]=useState('');
  const [ruleFilter,setRuleFilter]=useState([]),[rulePage,setRulePage]=useState(0);
  const [previewHost,setPreviewHost]=useState(''),[preview,setPreview]=useState(null),[previewMessage,setPreviewMessage]=useState(''),[historyRevision,setHistoryRevision]=useState('');
  useEffect(()=>{setPreview(null);setPreviewMessage('');},[managed?.revision,draft.revision,draft.domains,draft.directHosts,draft.relayHosts,draft.directSuffixes,draft.denyHosts,draft.denySuffixes,previewHost]);
  const clearPrivate = useCallback(() => {
    operation.current?.abort(); operation.current = null;
    sectionsReady.current=false;setSection('overview');setSamples([]);setLiveSampling(false);lastStatus.current=null;setPreviousStatus(null);setRuleFilter([]);setRulePage(0);setDeviceModal(false);setRuleModal(false);setDeviceSearch('');setAccessSearch('');setShowSecret(false);setStatus(null); setManaged(null); setDraft({...emptyDraft}); setCodes(null); setBusy(false); setConflicted(false);
    setDeviceId(''); setDeviceAction('add'); setMessage(''); setManageMessage(''); setUpdated(null);setRuleType('domains');setRuleValue('');setRuleSearch('');setRuleFeedback('');setAccessDraft({...emptyAccess});setPreviewHost('');setPreview(null);setPreviewMessage('');setHistoryRevision('');
  }, []);
  // Refreshes and navigation use the opaque cookie; only sensitive one-time
  // codes and drafts are discarded on page hide. Logout is explicit.
  useEffect(()=>{
    async function resume() {
      const ctrl=begin();if(!ctrl)return;
      try{await snapshot(ctrl);}
      catch(error){if(current(ctrl)&&error.status!==401&&error.status!==404)setMessage('resumeFailed');}
      finally{finish(ctrl);}
    }
    const onPageShow = event => { if (event.persisted) resume(); };
    window.addEventListener('pagehide',clearPrivate);
    window.addEventListener('pageshow',onPageShow);
    resume();
    return ()=>{window.removeEventListener('pagehide',clearPrivate);window.removeEventListener('pageshow',onPageShow);operation.current?.abort();operation.current=null;};
  },[clearPrivate]);
  function begin() {
    if(operation.current) return null;
    const ctrl = new AbortController(); operation.current=ctrl;setBusy(true);return ctrl;
  }
  function finish(ctrl) { if(operation.current===ctrl){operation.current=null;setBusy(false);} }
  function current(ctrl) { return operation.current===ctrl && !ctrl.signal.aborted; }
  async function snapshot(ctrl,{resetDraft=false,resetAccess=false}={}) {
    const nextStatus=await api('/api/admin/status',{signal:ctrl.signal});
    if(!nextStatus.cache || !Array.isArray(nextStatus.devices)) throw Error('status');
    let nextManaged=null;
    try {
      nextManaged=await api('/api/admin/management',{signal:ctrl.signal});
      if(!Array.isArray(nextManaged.domains)||!Array.isArray(nextManaged.directHosts)||!Array.isArray(nextManaged.audit)||!Number.isSafeInteger(nextManaged.revision))throw Error('management');
    }catch(error){if(error.status!==404)throw error;}
    if(!current(ctrl))return;
    if(nextManaged?.access!==undefined&&!Array.isArray(nextManaged.access))throw Error('access');
    if(nextManaged&&ruleKeys.some(key=>nextManaged[key]!==undefined&&!Array.isArray(nextManaged[key])))throw Error('policy');
    if(nextManaged?.policyHistory!==undefined&&!Array.isArray(nextManaged.policyHistory))throw Error('history');
    if(resetAccess)setAccessDraft(old=>accessDraftFor(nextManaged,old.id));
    if(!sectionsReady.current){
      const requested=window.location.hash.slice(1);
      const allowed=['overview','devices','gateway','diagnostics','operations',...(nextManaged?['policies','audit']:[])];
      setSection(allowed.includes(requested)?requested:'overview');sectionsReady.current=true;
    }else if(!nextManaged){setSection(old=>['policies','audit'].includes(old)?'overview':old);}
    setPreviousStatus(lastStatus.current);lastStatus.current=nextStatus;setSamples(old=>{const tail=old.at(-1);if(tail?.sampledAt===nextStatus.sampledAt)return old;return [...(tail&&tail.startedAt!==nextStatus.startedAt?[]:old),nextStatus].slice(-60);});setStatus(nextStatus);setManaged(nextManaged);setUpdated(new Date());setConflicted(false);
    setDraft(old=>!nextManaged||resetDraft||!old.dirty?savedDraft(nextManaged):old);
    if(!nextManaged){setManageMessage('');setCodes(null);}
    setMessage('');
  }
  async function login(event) {
    event.preventDefault();
    const input=event.currentTarget.elements.secret; const code=input.value.trim();input.value='';setShowSecret(false);
    if(!/^[a-f0-9]{64}$/.test(code)){setMessage('bad');return;}
    const ctrl=begin();if(!ctrl)return;
    setMessage('');
    try{await api('/api/admin/session',{method:'POST',body:{code},signal:ctrl.signal});if(current(ctrl)){setLogoutPending(false);await snapshot(ctrl);}}
    catch{if(current(ctrl)){clearPrivate();setMessage('bad');}}
    finally{finish(ctrl);}
  }
  async function refresh() {
    if(!status)return;const ctrl=begin();if(!ctrl)return;setManageMessage('');
    try{await snapshot(ctrl);}
    catch(error){if(current(ctrl)){if(error.status===401){clearPrivate();setMessage('sessionExpired');}else{setConflicted(true);setManageMessage('manageFailed');}}}
    finally{finish(ctrl);}
  }
  useEffect(()=>{
    if(!liveSampling||!status||!['diagnostics','operations'].includes(section)||busy)return;
    const timer=setInterval(()=>{if(!document.hidden)refresh();},15000);
    return ()=>clearInterval(timer);
  },[liveSampling,section,busy,updated]);
  async function modify(path,method,payload) {
    if(!managed?.writeEnabled||conflicted)return;
    const ctrl=begin();if(!ctrl)return;setCodes(null);setManageMessage('');
    try{
      const data=await api('/api/admin/management'+path,{method,body:payload,signal:ctrl.signal});
      if(!current(ctrl))return;
      if(data.revision!==payload.revision+1)throw Error('revision');
      if(path==='/device'&&['add','rotate'].includes(payload.action)&&!data.codes)throw Error('codes missing');
      if(data.codes){
        if(!/^[a-f0-9]{64}$/.test(data.codes.activation)||!/^[a-f0-9]{64}$/.test(data.codes.doh))throw Error('codes');
        setCodes(data.codes);
      }
      setManageMessage('saved');if(path==='/device')setDeviceModal(false);
      await snapshot(ctrl,{resetDraft:path==='/policy',resetAccess:path==='/device'&&payload.id===accessDraft.id});
    }catch(error){
      if(current(ctrl)){
        if(error.status===401){clearPrivate();setMessage('sessionExpired');}
        else {setConflicted(true);setManageMessage(error.status===409?'conflict':'manageFailed');}
      }
    }finally{finish(ctrl);}
  }
  async function logout() {
    clearPrivate();const ctrl=begin();if(!ctrl)return;
    try{await api('/api/admin/session',{method:'DELETE',signal:ctrl.signal});if(current(ctrl)){setLogoutPending(false);setMessage('signedOut');}}
    catch{if(current(ctrl)){setLogoutPending(true);setMessage('logoutFailed');}}
    finally{finish(ctrl);}
  }
  const stale=!!managed&&draft.revision!==managed.revision;
  const writeDisabled=busy||conflicted||!managed?.writeEnabled;
  const canSave=!writeDisabled&&!stale;
  const accessStale=!!accessDraft.id && accessDraft.revision!==managed?.revision;
  function selectAccess(id){setAccessDraft(accessDraftFor(managed,id));}
  function editAccess(key,value){setAccessDraft(old=>({...old,[key]:value,...(key==='staticIp'&&!value.trim()?{staticExpiry:''}:{})}));}
  function saveAccess(event){
    event.preventDefault();
    if(writeDisabled||accessStale||!accessDraft.id)return;
    const min=Number(accessDraft.leaseMinutes),lease=min*60;
    const ip=accessDraft.staticIp.trim(),until=accessDraft.staticExpiry?Math.floor(new Date(accessDraft.staticExpiry).getTime()/1000):0;
    if(!Number.isInteger(lease)||lease<0||lease>86400||(!Number.isFinite(until))||(!ip&&until)){setManageMessage('accessInvalid');return;}
    if(!window.confirm(t.confirmAccess))return;
    if(ip&&!window.confirm(t.confirmStatic))return;
    modify('/device','POST',{revision:accessDraft.revision,action:'access',id:accessDraft.id,access:{label:accessDraft.label,disabled:!!accessDraft.disabled,leaseSeconds:lease,staticIp:ip,staticUntil:until}});
  }
  const allRules=ruleKeys.flatMap(kind=>[...new Set(splitRules(draft[kind]||''))].map(value=>({kind,value})));
  const filteredRules=allRules.filter(r=>(!ruleFilter.length||ruleFilter.includes(r.kind))&&r.value.toLowerCase().includes(ruleSearch.trim().toLowerCase()));
  const pageSize=20, pageIndex=Math.min(rulePage,Math.max(0,Math.ceil(filteredRules.length/pageSize)-1));
  function addRule(event){
    event.preventDefault();if(!canSave)return;
    let value=ruleValue.trim().toLowerCase().replace(/\.$/,'');
    if(['domains','directSuffixes','denySuffixes'].includes(ruleType))value=value.replace(/^\./,'');
    if(!value||value.length>253||!value.split('.').every(x=>x.length<=63&&/^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?$/.test(x))){setRuleFeedback('ruleInvalid');return;}
    if(splitRules(draft[ruleType]).some(x=>x.toLowerCase()===value)){setRuleFeedback('ruleDuplicate');return;}
    setDraft(old=>({...old,[ruleType]:[...splitRules(old[ruleType]),value].join('\n'),dirty:true}));
    setRuleFeedback('ruleDraft');setRuleValue('');setRuleModal(false);
  }
  function removeRule(kind,value){
    if(!canSave)return;
    setDraft(old=>({...old,[kind]:splitRules(old[kind]).filter(x=>x!==value).join('\n'),dirty:true}));
    setRuleFeedback('ruleDraft');
  }
  async function inspectPolicy(event){
    event.preventDefault();if(!managed||stale)return;
    const ctrl=begin();if(!ctrl)return;setPreview(null);setPreviewMessage('');
    const request={revision:draft.revision,hostname:previewHost.trim()};
    try{
      const currentPolicy=await api('/api/admin/management/policy/preview',{method:'POST',body:request,signal:ctrl.signal});
      const draftPolicy=await api('/api/admin/management/policy/preview',{method:'POST',body:{...request,rules:policyPayload(draft)},signal:ctrl.signal});
      if(current(ctrl))setPreview({current:currentPolicy,draft:draftPolicy});
    }catch(error){if(current(ctrl)){if(error.status===401){clearPrivate();setMessage('sessionExpired');}else setPreviewMessage(error.status===409?'stale':'previewFailed');}}
    finally{finish(ctrl);}
  }
  async function loadHistory(){
    if(!managed||!historyRevision||writeDisabled)return;
    if(draft.dirty&&!window.confirm(t.discard))return;
    if(!window.confirm(t.confirmHistory))return;
    const ctrl=begin();if(!ctrl)return;setRuleFeedback('');
    try{
      const result=await api('/api/admin/management/policy/history',{method:'POST',body:{revision:managed.revision,restoreRevision:Number(historyRevision)},signal:ctrl.signal});
      if(current(ctrl)&&result.revision===managed.revision&&result.rules&&ruleKeys.every(k=>Array.isArray(result.rules[k]))){setDraft({...savedDraft({...result.rules,revision:result.revision}),dirty:true});setRuleFeedback('historyDraft');}
      else if(current(ctrl))setRuleFeedback('historyFailed');
    }catch(error){if(current(ctrl)){if(error.status===401){clearPrivate();setMessage('sessionExpired');}else setRuleFeedback('historyFailed');}}
    finally{finish(ctrl);}
  }
  function decisionLabel(d){return t['decision_'+d.action]||d.action;}
  function winningRule(d){return t['winner_'+d.ruleType]||d.ruleType;}
  const num=n=>new Intl.NumberFormat(language).format(n);
  const navSections=[['overview','01'],['devices','02'],...(managed?[['policies','03']]:[]),['gateway','04'],['diagnostics','05'],['operations','06'],...(managed?[['audit','07']]:[])];
  const navigate=id=>{if(!['diagnostics','operations'].includes(id))setLiveSampling(false);setDeviceModal(false);setRuleModal(false);setSection(id);window.history.replaceState(null,'','#'+id);};
  return <><Head><title>SmartDNS Gateway | Administration</title><meta name="description" content="Private resolver administration."/></Head>
    <main className="shell admin">
      <Header title={t.title} subtitle={t.subtitle} link="/" linkLabel={t.portal} language={language} toggle={toggle}/>
      {!status?<div className="login-layout" id="signin"><section className="login-brand"><GatewayMark className="login-mark"/><p className="eyebrow">{t.loginKicker}</p><h2>{t.loginHeadline}</h2><p>{t.loginIntro}</p><ul>{t.loginBenefits.map((item,i)=><li key={i}><span aria-hidden="true">✓</span>{item}</li>)}</ul><div className="login-art" aria-hidden="true"><span>DNS</span><span>TLS</span><span>EDGE</span></div></section><section className="panel login-panel"><span className="badge">{t.security}</span><h2>{t.signIn}</h2><p className="muted">{t.signInDetail}</p>
        <form id="login" onSubmit={login}><label htmlFor="secret">{t.code}</label><div className="password-field"><input id="secret" name="secret" type={showSecret?'text':'password'} maxLength={64} autoComplete="off" spellCheck={false} required dir="ltr"/><button type="button" className="icon-button" aria-label={showSecret?t.hide:t.show} onClick={()=>setShowSecret(x=>!x)}>{showSecret?t.hide:t.show}</button></div><button className="button full-button" disabled={busy}>{busy?t.busy:t.connect}</button></form><p id="message" role="status" className="muted">{message&&t[message]}</p>{logoutPending&&<button type="button" className="button secondary" onClick={logout} disabled={busy}>{t.retryLogout}</button>}<Tutorial title={t.loginHelp} steps={t.loginSteps}/>
      </section></div>:<div id="dashboard">
        <section className="toolbar"><div className="actions"><span id="version" className="badge" dir="ltr">{status.version}</span><span id="state" className="muted" role="status">{t.updated} {updated&&new Intl.DateTimeFormat(language,{timeStyle:'short'}).format(updated)}</span></div><div className="actions"><button id="refresh" type="button" className="button secondary" disabled={busy} onClick={refresh}>{busy?t.busy:t.refresh}</button><button id="logout" type="button" className="button secondary" onClick={logout}>{t.logout}</button></div></section>
        <div className="admin-layout">
          <aside className="admin-sidebar"><p className="eyebrow">{t.workspace}</p><nav aria-label={t.workspace} className="section-nav">{navSections.map(([id,n])=><button type="button" className={'section-link '+(section===id?'selected':'')} key={id} id={'nav-'+id} aria-current={section===id?'page':undefined} onClick={()=>navigate(id)}><span className="nav-number" aria-hidden="true">{n}</span><span>{t['nav_'+id]}{id==='policies'&&draft.dirty&&<span className="nav-dot" aria-label={t.unsaved}>●</span>}</span></button>)}</nav><div className="sidebar-info"><span className="eyebrow">{t.security}</span><p>{t.sidebarDetail}</p></div></aside>
          <div className="admin-content"><div className="page-intro"><p className="eyebrow">{t.workspace} / {t['nav_'+section]}</p><h2>{t['nav_'+section]}</h2><p>{t['desc_'+section]}</p></div><Tutorial title={t.sectionGuide} steps={t.sectionGuides[section]||t.sectionGuides.overview}/>
          {section==='overview'&&<><Metrics status={status} t={t} language={language}/><section className="panel overview-summary"><h3>{t.quickActions}</h3><div className="quick-grid">{navSections.filter(([id])=>id!=='overview').map(([id])=><button type="button" className="quick-link" key={id} onClick={()=>{navigate(id);requestAnimationFrame(()=>document.getElementById('nav-'+id)?.focus());}}><strong>{t['nav_'+id]}</strong><span>{t['desc_'+id]}</span><span aria-hidden="true" className="quick-arrow">→</span></button>)}</div></section></>}
          {section==='diagnostics'&&<><Reliability status={status} samples={samples} live={liveSampling} setLive={setLiveSampling} t={t} language={language}/><Metrics status={status} t={t} language={language} diagnostics/><section className="panel"><h3>{t.diagnosticsNoteTitle}</h3><p className="muted">{t.diagnosticsNote}</p></section></>}
          {section==='operations'&&<><Reliability status={status} samples={samples} live={liveSampling} setLive={setLiveSampling} t={t} language={language}/><Operations status={status} previous={previousStatus} t={t} language={language} managed={managed}/></>}
          {section==='gateway'&&<GatewaySettings t={t} language={language} managed={managed} updated={updated} onUnauthorized={()=>{clearPrivate();setMessage('sessionExpired');}}/>}
        <div hidden={section!=='devices'}><Devices status={status} managed={managed} t={t} language={language} writeDisabled={writeDisabled} search={deviceSearch} onSearch={setDeviceSearch} onSelect={id=>{setDeviceId(id);setDeviceAction('rotate');selectAccess(id);document.getElementById('access-device')?.focus();}}/></div>
        {managed&&<section className="management" id="management" hidden={!["devices","policies","audit"].includes(section)}>
          <div className="panel management-meta">
          <div className="section-heading"><div><p className="eyebrow">{t.revision} {num(managed.revision)}</p><h2>{t.manageTitle}</h2></div><span id="managedMode" className="badge">{t[managed.writeEnabled?'writeMode':'readOnly']}</span></div>
          <p id="manageMessage" role="status" className="muted">{manageMessage&&t[manageMessage]}{stale&&<span className="warn"> {t.stale}</span>}</p></div>
          <div hidden={section!=='devices'}><section className="panel"><div className="section-heading"><div><h3>{t.credentialsTitle}</h3><p className="muted">{t.credentialsDetail}</p></div><button type="button" id="device-open" className="button" disabled={writeDisabled} onClick={()=>setDeviceModal(true)}>{t.manageCredentials}</button></div>
          <Modal id="device-modal" open={deviceModal} title={t.manageCredentials} description={t.credentialsDetail} onClose={()=>setDeviceModal(false)} closeLabel={t.close} busy={busy}><form id="deviceForm" onSubmit={e=>{e.preventDefault();if(writeDisabled)return;if(deviceAction!=='add'&&!window.confirm(t.confirmRevoke))return;modify('/device','POST',{revision:managed.revision,action:deviceAction,id:deviceId.trim()});}}>
            <label htmlFor="deviceId">{t.idLabel}</label><div className="row"><input id="deviceId" value={deviceId} onChange={e=>setDeviceId(e.target.value)} maxLength={32} pattern="[a-z0-9](?:[a-z0-9_]|-){0,31}" required autoComplete="off" spellCheck={false} disabled={writeDisabled} dir="ltr"/>
              <select id="deviceAction" aria-label={t.device} value={deviceAction} onChange={e=>setDeviceAction(e.target.value)} disabled={writeDisabled}>{['add','rotate','revoke'].map(action=><option key={action} value={action}>{t[action]}</option>)}</select><button id="deviceSubmit" className="button" disabled={writeDisabled}>{t.apply}</button></div>
          </form></Modal>
          {codes&&<div id="codeBox" className="one-time"><h3>{t.oneTime}</h3>
            {[['activation',t.activationLabel,'activationCode'],['doh',t.dohLabel,'dohCode']].map(([key,label,id])=><div key={key}><div className="section-heading"><p>{label}</p><CopyButton value={codes[key]} label={t.copy} copied={t.copied} failed={t.copyFailed}/></div><pre id={id} dir="ltr">{codes[key]}</pre></div>)}
            <button type="button" className="button secondary" id="clearCodes" onClick={()=>setCodes(null)}>{t.clear}</button>
          </div>}</section>
          <section aria-labelledby="access-heading" className="panel">
            <h3 id="access-heading">{t.deviceAccess}</h3>
            <p className="muted">{managed.roamingPersistent?t.persistentOn:t.persistentOff}</p>{status.roamingLastCheckpoint&&<p className="muted">{t.lastCheckpoint}: {new Date(status.roamingLastCheckpoint).toLocaleString(language)}</p>}
            {Array.isArray(managed.access)?<form id="access-form" onSubmit={saveAccess}>
              <label htmlFor="access-search">{t.searchDevices}</label><input id="access-search" value={accessSearch} onChange={e=>setAccessSearch(e.target.value)} placeholder={t.searchDevices}/><label htmlFor="access-device">{t.selectDevice}</label>
              <select id="access-device" value={accessDraft.id} onChange={e=>selectAccess(e.target.value)} disabled={busy}><option value="">{t.selectDevice}</option>{managed.devices.filter(id=>id===accessDraft.id||id.toLowerCase().includes(accessSearch.trim().toLowerCase())).map(id=><option key={id} value={id}>{id}</option>)}</select>
              {accessDraft.id&&<>
                <label htmlFor="access-label">{t.deviceLabel}</label><input id="access-label" value={accessDraft.label} maxLength={96} onChange={e=>editAccess('label',e.target.value)} disabled={writeDisabled||accessStale}/>
                <label className="check-label"><input id="access-disabled" type="checkbox" checked={accessDraft.disabled} onChange={e=>editAccess('disabled',e.target.checked)} disabled={writeDisabled||accessStale}/>{t.disableDevice}</label>
                <label htmlFor="access-lease">{t.leaseMinutes} ({t.defaultLease}: {num((managed.defaultLeaseSeconds||21600)/60)})</label><input id="access-lease" type="number" min={0} max={1440} step={1} value={accessDraft.leaseMinutes} onChange={e=>editAccess('leaseMinutes',e.target.value)} disabled={writeDisabled||accessStale}/>
                <label htmlFor="access-static-ip">{t.staticIP}</label><input id="access-static-ip" value={accessDraft.staticIp} onChange={e=>editAccess('staticIp',e.target.value)} dir="ltr" maxLength={15} autoComplete="off" disabled={writeDisabled||accessStale}/>
                <p className="muted">{t.staticWarning}</p>
                <label htmlFor="access-static-expiry">{t.staticExpiry}</label><input id="access-static-expiry" type="datetime-local" value={accessDraft.staticExpiry} onChange={e=>editAccess('staticExpiry',e.target.value)} disabled={writeDisabled||accessStale||!accessDraft.staticIp.trim()}/>
                {accessStale&&<p className="warn">{t.stale}</p>}
                <div className="actions"><button id="access-submit" className="button" disabled={writeDisabled||accessStale}>{t.saveAccess}</button><button type="button" className="button secondary" onClick={()=>selectAccess(accessDraft.id)} disabled={busy}>{t.resetRules}</button></div>
              </>}
            </form>:<p className="muted">{t.accessUnavailable}</p>}
          </section>
          </div><div hidden={section!=='policies'}>
          <section aria-labelledby="rules-heading" className="panel rule-editor">
            <div className="section-heading"><div><h3 id="rules-heading">{t.policyEditor}</h3><p className="muted">{t.ruleEditorDetail}</p></div><button id="rule-open" type="button" className="button" disabled={!canSave} onClick={()=>setRuleModal(true)}>{t.addRule}</button></div>
            <Modal id="rule-modal" open={ruleModal} title={t.addRule} description={t.ruleEditorDetail} onClose={()=>setRuleModal(false)} closeLabel={t.close}><form onSubmit={addRule}><label htmlFor="rule-value">{t.ruleDomain}</label><div className="row"><input id="rule-value" value={ruleValue} onChange={e=>setRuleValue(e.target.value)} dir="ltr" maxLength={253} spellCheck={false} disabled={!canSave} required/><select aria-label={t.ruleAction} id="rule-type" value={ruleType} onChange={e=>setRuleType(e.target.value)} disabled={!canSave}>{Object.entries(ruleKinds).map(([key,label])=><option key={key} value={key}>{t[label]}</option>)}</select><button id="rule-add" className="button secondary" disabled={!canSave}>{t.addRule}</button></div><p role="status" className="warn">{['ruleInvalid','ruleDuplicate'].includes(ruleFeedback)&&t[ruleFeedback]}</p></form></Modal>
            <p className="muted" role="status">{ruleFeedback&&t[ruleFeedback]}</p>
            <div className="filter-grid"><div><label htmlFor="rule-search">{t.searchRules}</label><input id="rule-search" value={ruleSearch} onChange={e=>{setRuleSearch(e.target.value);setRulePage(0);}} dir="ltr"/></div><div><label>{t.ruleAction}</label><MultiSelect id="rule-filter" label={t.ruleAction} values={ruleFilter} onChange={values=>{setRuleFilter(values);setRulePage(0);}} options={Object.entries(ruleKinds).map(([key,label])=>[key,t[label]])} allLabel={t.allTypes} selectedLabel={t.selectedTypes}/></div></div>
            <p className="muted">{filteredRules.length?num(pageIndex*pageSize+1)+'–'+num(Math.min(filteredRules.length,(pageIndex+1)*pageSize)):'0'} / {num(filteredRules.length)}</p>
            <div className="table-wrap"><table><thead><tr><th scope="col">{t.ruleDomain}</th><th scope="col">{t.ruleAction}</th><th scope="col">{t.actions}</th></tr></thead><tbody>{filteredRules.slice(pageIndex*pageSize,(pageIndex+1)*pageSize).map(r=><tr key={r.kind+':'+r.value}><td dir="ltr">{r.value}</td><td>{t[ruleKinds[r.kind]]}</td><td><button type="button" className="button secondary" disabled={!canSave} onClick={()=>removeRule(r.kind,r.value)}>{t.removeRule}</button></td></tr>)}</tbody></table></div><div className="pagination"><button type="button" className="button secondary small-button" disabled={pageIndex===0} onClick={()=>setRulePage(pageIndex-1)}>{t.previous}</button><button type="button" className="button secondary small-button" disabled={(pageIndex+1)*pageSize>=filteredRules.length} onClick={()=>setRulePage(pageIndex+1)}>{t.next}</button></div>
          </section>
          <section className="panel"><h3>{t.policySaveTitle}</h3><p className="muted">{t.policySaveDetail}</p><form id="policyForm" onSubmit={e=>{e.preventDefault();if(!canSave||!window.confirm(t.confirmPolicy))return;modify('/policy','PUT',{revision:draft.revision,...policyPayload(draft)});}}>
            <details id="bulk-editor"><summary>{t.bulkEdit}</summary><label htmlFor="domainRules">{t.domainsLabel}</label><textarea id="domainRules" rows={7} spellCheck={false} dir="ltr" value={draft.domains} disabled={writeDisabled} onChange={e=>setDraft(old=>({...old,domains:e.target.value,dirty:true}))}/>
            <label htmlFor="directRules">{t.directLabel}</label><textarea id="directRules" rows={5} spellCheck={false} dir="ltr" value={draft.directHosts} disabled={writeDisabled} onChange={e=>setDraft(old=>({...old,directHosts:e.target.value,dirty:true}))}/>
            <details id="advanced-rule-lists"><summary>{t.advancedLists}</summary>{ruleKeys.slice(1).filter(k=>k!=='directHosts').map(k=><div key={k}><label htmlFor={'bulk-'+k}>{t[ruleKinds[k]]}</label><textarea id={'bulk-'+k} rows={4} spellCheck={false} dir="ltr" value={draft[k]||''} disabled={writeDisabled} onChange={e=>setDraft(old=>({...old,[k]:e.target.value,dirty:true}))}/></div>)}</details>
            </details><div className="draft-bar"><span className={draft.dirty?'warn':'muted'}>{draft.dirty?t.unsaved:t.noDraft}</span><div className="actions"><button className="button" id="policySubmit" disabled={!canSave}>{t.save}</button><button type="button" className="button secondary" id="resetRules" disabled={busy} onClick={()=>{if(!draft.dirty||window.confirm(t.discard)){setDraft(savedDraft(managed));setManageMessage('');}}}>{t.resetRules}</button></div></div>
          </form></section>
          <section className="panel" aria-labelledby="preview-title">
            <h3 id="preview-title">{t.previewTitle}</h3><p className="muted">{t.previewDetail}</p>
            <form id="preview-form" onSubmit={inspectPolicy}><label htmlFor="preview-host">{t.ruleDomain}</label><div className="row"><input id="preview-host" dir="ltr" disabled={busy} maxLength={253} spellCheck={false} required value={previewHost} onChange={e=>setPreviewHost(e.target.value)}/><button id="preview-submit" className="button secondary" disabled={busy||stale}>{t.previewButton}</button></div></form>
            <p className="muted" role="status">{previewMessage&&t[previewMessage]}</p>
            {preview&&<div className="endpoint-grid" id="preview-result">{[['current',t.currentPolicy],['draft',t.draftPolicy]].map(([key,label])=><article className="panel" key={key}><p className="eyebrow">{label}</p><h3 id={'decision-'+key}>{decisionLabel(preview[key])}</h3><p>{winningRule(preview[key])}</p>{preview[key].match&&<p dir="ltr" className="muted">{preview[key].match}</p>}</article>)}</div>}
          </section>
          <section className="panel" aria-labelledby="history-title"><h3 id="history-title">{t.historyTitle}</h3><p className="muted">{t.historyDetail}</p>
            {(managed.policyHistory||[]).length?<div className="row"><select id="history-revision" disabled={busy} aria-label={t.historyTitle} value={historyRevision} onChange={e=>setHistoryRevision(e.target.value)}><option value="">{t.pickRevision}</option>{[...managed.policyHistory].reverse().map(h=><option key={h.revision} value={h.revision}>#{h.revision} · {new Date(h.at).toLocaleString(language)} · {num(h.ruleCount)}</option>)}</select><button type="button" id="history-load" className="button secondary" disabled={writeDisabled||!historyRevision} onClick={loadHistory}>{t.loadHistory}</button></div>:<p className="muted">{t.noHistory}</p>}
          </section>
          </div><section className="panel" hidden={section!=='audit'}><h3>{t.auditTitle}</h3><p className="muted">{t.auditDetail}</p>
          <ol id="auditEntries" className="audit">{[...managed.audit].reverse().map(event=><li key={event.revision}><span className="audit-revision" dir="ltr">#{event.revision}</span><span>{new Date(event.at).toLocaleString(language)}</span><strong>{t[event.action]||event.action}</strong>{event.deviceId&&<span dir="ltr">{event.deviceId}</span>}</li>)}</ol></section>
        </section>}
        </div></div>
      </div>}
      <Toast text={manageMessage?t[manageMessage]:message?t[message]:ruleFeedback?t[ruleFeedback]:''} kind={manageMessage==='saved'||ruleFeedback==='ruleDraft'?'success':manageMessage||message?'error':'info'} dismiss={t.close}/>
      <footer>{t.privacy} · <a href="/">{t.back}</a></footer>
    </main></>;
}
