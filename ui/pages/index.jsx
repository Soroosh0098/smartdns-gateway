import Head from 'next/head';
import { useCallback, useEffect, useRef, useState } from 'react';
import { api, checkConnection } from '../lib/gateway';
import { CopyButton, Header, useLanguage } from '../lib/components';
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
  const [activationLease,setActivationLease]=useState(null);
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
    api('/api/config', { signal: ctrl.signal }).then(data => {
      if (!ctrl.signal.aborted) {
        if (typeof data.address !== 'string' || typeof data.hostname !== 'string') setConfigFailed(true);
        else setConfig(data);
      }
    }).catch(() => { if (!ctrl.signal.aborted) setConfigFailed(true); });
    refreshAccess(); runProbe();
    return () => { ctrl.abort(); probeRef.current?.abort(); accessRef.current?.abort(); activateRef.current?.abort(); };
  }, [refreshAccess, runProbe]);
  async function activateNetwork(event) {
    event.preventDefault();
    const input = event.currentTarget.elements.code;
    const code = input.value.trim(); input.value = '';
    if (!/^[a-f0-9]{64}$/.test(code)) { setActivation('activationFailed'); return; }
    const ctrl = new AbortController(); activateRef.current?.abort(); activateRef.current = ctrl;
    setActivating(true); setActivation('activating');setActivationLease(null);
    try {
      const result=await api('/api/activate', { method: 'POST', body: { code }, signal: ctrl.signal });
      if (!ctrl.signal.aborted) { setActivationLease(result);setActivation('activationSuccess'); refreshAccess(); runProbe(); }
    } catch (error) {
      if (!ctrl.signal.aborted) setActivation(error.status === 429 ? 'activationRate' : error.status ? 'activationFailed' : 'networkError');
    } finally { if (!ctrl.signal.aborted) setActivating(false); }
  }
  const stateClass = ['connected','systemConnected'].includes(probe) ? 'is-good' : ['checking','systemChecking','notDetected'].includes(probe) ? 'is-checking' : 'is-bad';
  return <><Head><title>SmartDNS Gateway | Connection check</title><meta name="description" content="Verify your private DNS connection." /></Head>
    <main className="shell portal">
      <Header title={t.title} subtitle={t.subtitle} link="/admin.html" linkLabel={t.admin} language={language} toggle={toggle}/>
      <section className={'panel hero ' + stateClass} aria-labelledby="status">
        <p className="eyebrow">{t.connection}</p>
        <div className="status-ring" aria-hidden="true">{['connected','systemConnected'].includes(probe) ? '✓' : ['checking','systemChecking'].includes(probe) ? '…' : '!'}</div>
        <h2 id="status" role="status">{t[probe]}</h2><p className="muted hero-detail">{t[probe + 'Detail']}</p>
        <button id="check" className="button" type="button" disabled={checking} onClick={()=>runProbe()}>{checking ? t.testing : t.test}</button>
        <p id="access" className="access-indicator" role="status">{t[access]}</p>
        <p className="muted">{t.distinction}</p>
        <div className="actions"><button id="system-check" className="button secondary" type="button" onClick={()=>runProbe(true)}>{t.systemTest}</button></div>
        {manualToken&&<div className="one-time" id="system-instructions"><p>{t.systemInstructions}</p><pre dir="ltr">nslookup {manualToken}.probe.{window.location.hostname}</pre><CopyButton value={'nslookup '+manualToken+'.probe.'+window.location.hostname} label={t.copy} copied={t.copied}/><p className="muted">{t.nxdomain}</p></div>}

      </section>
      <section className="endpoint-grid" aria-label="DNS configuration">
        {[['address', t.serverAddress, t.addressHint], ['hostname', t.serverHostname, t.hostnameHint]].map(([key,label,hint]) =>
          <article className="panel endpoint" key={key}><p className="eyebrow">{label}</p><div className="endpoint-value"><strong id={'server-'+key} dir="ltr">{config?.[key] || (configFailed ? t.unavailable : t.loading)}</strong>{config?.[key] && <CopyButton value={config[key]} label={t.copy} copied={t.copied}/>}</div><p className="muted">{hint}</p></article>)}
      </section>
      <section className="panel activation"><div className="section-heading"><div><p className="eyebrow">{t.roaming}</p><h2>{t.activateTitle}</h2></div><span className="badge">{t.private}</span></div>
        <p className="muted">{t.activateDetail}</p>
        <form id="activate" onSubmit={activateNetwork}><label htmlFor="code">{t.code}</label><div className="row"><input id="code" name="code" type="password" maxLength={64} autoComplete="off" spellCheck={false} placeholder={t.placeholder} required dir="ltr"/><button className="button" type="submit" disabled={activating}>{activating?t.activating:t.activate}</button></div><p id="activation-result" role="status" className="muted">{activation && t[activation]} {activationLease?.permanent===true?t.staticLease:typeof activationLease?.leaseSeconds==='number'&&activationLease.leaseSeconds>0?t.leaseRemaining+' '+new Intl.NumberFormat(language).format(Math.ceil(activationLease.leaseSeconds/60))+' '+t.minutes:''}</p></form>
      </section>
      <section className="panel steps"><h2>{t.steps}</h2><ol><li>{t.step1}</li><li>{t.step2}</li><li>{t.step3}</li></ol></section>
      <footer>{t.privacy} · <a href="/admin.html">{t.admin}</a></footer>
    </main></>;
}
