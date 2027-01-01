import Head from 'next/head';
import { useCallback, useEffect, useRef, useState } from 'react';
import { api, checkConnection } from '../lib/gateway';
import { CopyButton, Header, useLanguage, Toast } from '../lib/components';
import { ClientSharing } from '../lib/client-sharing';
import { SetupGuide } from '../lib/setup-guide';
import { portalTranslations } from '../lib/translations';

export default function Portal() {
  const [language, toggle] = useLanguage();
  const t = portalTranslations[language];
  const [config, setConfig] = useState(null);
  const [configFailed, setConfigFailed] = useState(false);
  const [access, setAccess] = useState('accessUnknown');
  const [probe, setProbe] = useState('checking');
  const [checking, setChecking] = useState(false);
  const [manualToken,setManualToken]=useState('');
  const [activation, setActivation] = useState(null);
  const [mode,setMode]=useState('renew');const [showCode,setShowCode]=useState(false);const [profile,setProfile]=useState(null);
  const [activationLease,setActivationLease]=useState(null);
  const [personal,setPersonal]=useState(null),[personalError,setPersonalError]=useState(false);
  const [activating, setActivating] = useState(false);
  const probeRef = useRef(null), activateRef = useRef(null), accessRef = useRef(null);
  const refreshAccess = useCallback(async () => {
    accessRef.current?.abort();
    const ctrl = new AbortController(); accessRef.current = ctrl;
    try {
      const result = await api('/api/access', { signal: ctrl.signal });
      if (!ctrl.signal.aborted) setAccess(result.active === true ? 'accessActive' : 'accessInactive');
    } catch { if (!ctrl.signal.aborted) setAccess('accessUnavailable'); }
  }, []);
  const runProbe = useCallback(async (manual=false) => {
    probeRef.current?.abort();
    const ctrl = new AbortController(); probeRef.current = ctrl;
    setChecking(true); setProbe(manual?'systemChecking':'checking'); setManualToken('');
    try {
      const result = await checkConnection(ctrl.signal,{manual,onToken:setManualToken});
      if (!ctrl.signal.aborted) setProbe(result ? (manual?'systemConnected':'connected') : (manual?'systemNotDetected':'notDetected'));
    } catch { if (!ctrl.signal.aborted) setProbe('unavailable'); }
    finally { if (!ctrl.signal.aborted) { setChecking(false); setManualToken(''); refreshAccess(); } }
  }, [refreshAccess]);
  useEffect(() => {
    const ctrl = new AbortController();
    const fragment=window.location.hash;
    if(fragment.startsWith('#client=')){
      window.history.replaceState(null,'',window.location.pathname+window.location.search);
      const code=fragment.slice(8);
      if(/^[a-f0-9]{64}$/.test(code)){
        api('/api/client/share',{method:'POST',body:{code},signal:ctrl.signal}).then(result=>{if(!ctrl.signal.aborted){setPersonal(result);setProfile(result.profile);}}).catch(()=>{if(!ctrl.signal.aborted)setPersonalError(true);});
      }else setPersonalError(true);
    }
    api('/api/config', { signal: ctrl.signal }).then(data => {
      if (!ctrl.signal.aborted) {
        if (typeof data.address !== 'string' || typeof data.hostname !== 'string') setConfigFailed(true);
        else setConfig(data);
      }
    }).catch(() => { if (!ctrl.signal.aborted) setConfigFailed(true); });
    refreshAccess(); runProbe();
    const hide=()=>{activateRef.current?.abort();setProfile(null);setPersonal(null);setPersonalError(false);setActivationLease(null);setActivation(null);setActivating(false);setShowCode(false);const input=document.getElementById('code');if(input)input.value='';};window.addEventListener('pagehide',hide);
    return () => { window.removeEventListener('pagehide',hide);ctrl.abort(); probeRef.current?.abort(); accessRef.current?.abort(); activateRef.current?.abort(); };
  }, [refreshAccess, runProbe]);
  async function activateNetwork(event) {
    event.preventDefault();
    const input = event.currentTarget.elements.code;
    const code = input.value.trim(); input.value = '';setShowCode(false);setProfile(null);
    if (!/^[a-f0-9]{64}$/.test(code)) { setActivation('activationFailed'); return; }
    const ctrl = new AbortController(); activateRef.current?.abort(); activateRef.current = ctrl;
    setActivating(true); setActivation('activating');setActivationLease(null);setProfile(null);
    try {
      const result=await api(mode==='renew'?'/api/activate':'/api/client/status', { method: 'POST', body: { code }, signal: ctrl.signal });
      if (!ctrl.signal.aborted) { setActivationLease(result);setProfile(result.profile||null);setActivation(mode==='renew'?'activationSuccess':'profileLoaded');refreshAccess();if(mode==='renew')runProbe(); }
    } catch (error) {
      if (!ctrl.signal.aborted) setActivation(error.status === 429 ? 'activationRate' : error.status ? 'activationFailed' : 'networkError');
    } finally { if (!ctrl.signal.aborted) setActivating(false); }
  }
  async function activatePersonal(){
    const code=personal?.share?.codes?.activation;if(!code)return;
    const ctrl=new AbortController();activateRef.current?.abort();activateRef.current=ctrl;setActivating(true);
    try{const result=await api('/api/activate',{method:'POST',body:{code},signal:ctrl.signal});if(!ctrl.signal.aborted){setProfile(result.profile);setPersonal(old=>old?{...old,profile:result.profile}:old);setActivation('activationSuccess');refreshAccess();runProbe();}}
    catch{if(!ctrl.signal.aborted)setActivation('activationFailed');}finally{if(!ctrl.signal.aborted)setActivating(false);}
  }
  const stateClass = ['connected','systemConnected'].includes(probe) ? 'is-good' : ['checking','systemChecking','notDetected'].includes(probe) ? 'is-checking' : 'is-bad';
  return <><Head><title>SmartDNS Gateway | Connection check</title><meta name="description" content="Verify your private DNS connection." /></Head>
    <main className="shell portal portal-rich">
      <Header title={t.title} subtitle={t.subtitle} link={config?.primaryHostname&&config.primaryHostname!==config.hostname?'https://'+config.primaryHostname+'/admin.html':'/admin.html'} linkLabel={t.admin} language={language} toggle={toggle}/>
      {personalError&&<section role="alert" className="panel warn">{t.personalUnavailable}</section>}
      {personal&&<section className="panel personal-client" id="personal-client"><div className="section-heading"><div><p className="eyebrow">{t.personalKicker}</p><h2>{personal.profile.label||personal.profile.device}</h2><p className="muted">{t.personalHelp}</p></div><span className="badge">{personal.profile.expiresAt?new Date(personal.profile.expiresAt*1000).toLocaleString(language):t.noExpiry}</span></div><p>{personal.profile.active?t.profileActive:t.profileInactive}</p><div className="actions"><button type="button" id="personal-activate" className="button" onClick={activatePersonal} disabled={activating}>{t.activate}</button><button type="button" className="button secondary" onClick={()=>{setPersonal(null);setProfile(null);}}>{t.close}</button></div><ClientSharing share={personal.share} id={personal.profile.device} t={t} qr={false}/></section>}
      <div className="portal-intro"><p className="eyebrow">{t.workspaceKicker}</p><h2>{t.workspaceTitle}</h2><p>{t.workspaceDetail}</p></div><div className="portal-main-grid"><section className={'panel hero ' + stateClass} aria-labelledby="status">
        <p className="eyebrow">{t.connection}</p>
        <div className="status-ring" aria-hidden="true">{['connected','systemConnected'].includes(probe) ? '✓' : ['checking','systemChecking'].includes(probe) ? '…' : '!'}</div>
        <h2 id="status" role="status">{t[probe]}</h2><p className="muted hero-detail">{t[probe + 'Detail']}</p>
        <button id="check" className="button" type="button" disabled={checking} onClick={()=>runProbe()}>{checking ? t.testing : t.test}</button>
        <p id="access" className="access-indicator" role="status">{t[access]}</p>
        <p className="muted">{t.distinction}</p>{typeof config?.adblockEnabled==='boolean'&&<p className="badge" id="portal-adblock">{config.adblockEnabled?t.adblockPortalOn:t.adblockPortalOff}</p>}
        <div className="actions"><button id="system-check" className="button secondary" type="button" onClick={()=>runProbe(true)}>{t.systemTest}</button></div>
        {manualToken&&<div className="one-time" id="system-instructions"><p>{t.systemInstructions}</p><pre dir="ltr">nslookup {manualToken}.probe.{window.location.hostname}</pre><CopyButton value={'nslookup '+manualToken+'.probe.'+window.location.hostname} label={t.copy} copied={t.copied}/><p className="muted">{t.nxdomain}</p></div>}

      </section>
      <section className="panel activation"><div className="section-heading"><div><p className="eyebrow">{t.roaming}</p><h2>{t.activateTitle}</h2></div><span className="badge">{t.private}</span></div><p className="muted">{t.activateDetail}</p><fieldset className="segmented"><legend>{t.accessAction}</legend><label><input type="radio" name="access-mode" value="renew" checked={mode==='renew'} onChange={()=>setMode('renew')} disabled={activating}/>{t.renew}</label><label><input type="radio" name="access-mode" value="inspect" checked={mode==='inspect'} onChange={()=>setMode('inspect')} disabled={activating}/>{t.inspect}</label></fieldset>
        <form id="activate" onSubmit={activateNetwork}><label htmlFor="code">{t.code}</label><div className="password-field"><input id="code" name="code" type={showCode?'text':'password'} maxLength={64} autoComplete="off" spellCheck={false} placeholder={t.placeholder} required dir="ltr"/><button type="button" className="icon-button" aria-label={showCode?t.hide:t.show} onClick={()=>setShowCode(x=>!x)}>{showCode?t.hide:t.show}</button></div><button className="button full-button" type="submit" disabled={activating}>{activating?t.activating:mode==='renew'?t.activate:t.inspect}</button><p id="activation-result" role="status" className="muted">{activation && t[activation]} {activationLease?.permanent===true?t.staticLease:typeof activationLease?.leaseSeconds==='number'&&activationLease.leaseSeconds>0?t.leaseRemaining+' '+new Intl.NumberFormat(language).format(Math.ceil(activationLease.leaseSeconds/60))+' '+t.minutes:''}</p></form>
        {profile&&<div className="client-profile" id="client-profile"><div className="section-heading"><strong>{profile.label||profile.device||t.sharedProfile}</strong><span className={profile.active?'badge':'warn'}>{profile.active?t.profileActive:t.profileInactive}</span></div><p className="muted">{t.profileDetail}</p><p>{profile.permanent?t.staticLease:profile.leaseSeconds>0?t.leaseRemaining+' '+new Intl.NumberFormat(language).format(Math.ceil(profile.leaseSeconds/60))+' '+t.minutes:t.profileInactive}</p></div>}<p className="muted small-print">{t.codePrivacy}</p></section></div>
      <section className="endpoint-grid" aria-label="DNS configuration">
        {[['address', t.serverAddress, t.addressHint], ['hostname', t.serverHostname, t.hostnameHint], ...(config?.addressIPv6?[['addressIPv6',t.ipv6Address,t.ipv6Hint]]:[])].map(([key,label,hint]) =>
          <article className="panel endpoint" key={key}><p className="eyebrow">{label}</p><div className="endpoint-value"><strong id={'server-'+key} dir="ltr">{config?.[key] || (configFailed ? t.unavailable : t.loading)}</strong>{config?.[key] && <CopyButton value={config[key]} label={t.copy} copied={t.copied}/>}</div><p className="muted">{hint}</p></article>)}
      </section>
      <div className="portal-guide-grid"><SetupGuide config={config} personal={personal?.share} t={t}/><section className="panel qr-panel"><p className="eyebrow">{t.onboardKicker}</p><h2>{t.onboardTitle}</h2><p className="muted">{t.onboardDetail}</p>{config&&<><img className="onboarding-qr" width="216" height="216" src="/api/onboarding.png" alt={t.qrAlt}/><p className="public-url" dir="ltr">https://{config.primaryHostname||config.hostname}/</p><CopyButton value={'https://'+(config.primaryHostname||config.hostname)+'/'} label={t.copy} copied={t.copied}/></>}<p className="muted small-print">{t.qrPrivacy}</p></section></div>
      <Toast text={activation&&activation!=='activating'?t[activation]:''} kind={['activationSuccess','profileLoaded'].includes(activation)?'success':'error'} dismiss={t.dismiss}/>
      <footer>{t.privacy} · <a href="/admin.html">{t.admin}</a></footer>
    </main></>;
}
