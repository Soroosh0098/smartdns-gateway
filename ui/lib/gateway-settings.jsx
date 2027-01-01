import { useEffect, useRef, useState } from 'react';
import { api } from './gateway';
import { DashboardGatewayControl } from './dashboard-controls';

export function GatewaySettings({t,language,managed,updated,onUnauthorized}) {
  const [info,setInfo]=useState(null), [error,setError]=useState(false);
  const operation=useRef(null);
  useEffect(()=>()=>operation.current?.abort(),[]);
  const [host,setHost]=useState(''), [preview,setPreview]=useState(null), [message,setMessage]=useState(''), [busy,setBusy]=useState(false);
  useEffect(()=>{
    const ctrl=new AbortController();
    setError(false);setInfo(null);
    api('/api/admin/gateway',{signal:ctrl.signal}).then(data=>{
      if(!ctrl.signal.aborted){if(data.hostname&&data.certificate)setInfo(data);else setError(true);}
    }).catch(e=>{if(!ctrl.signal.aborted){if(e.status===401)onUnauthorized();else setError(true);}});
    return ()=>ctrl.abort();
  },[updated]);
  useEffect(()=>{setPreview(null);setMessage('');},[host,managed?.revision]);
  async function check(e){
    e.preventDefault();if(busy||!managed)return;
    const ctrl=new AbortController();operation.current=ctrl;const candidate=host.trim();setBusy(true);setPreview(null);setMessage('');
    try {
      const result=await api('/api/admin/gateway/preview',{method:'POST',body:{hostname:candidate,revision:managed.revision},signal:ctrl.signal});
      if(!ctrl.signal.aborted)setPreview({...result,input:candidate});
    } catch(e){if(!ctrl.signal.aborted){if(e.status===401)onUnauthorized();else setMessage(e.status===409?'stale':'gatewayInvalid');}}
    finally{if(!ctrl.signal.aborted)setBusy(false);}
  }
  const visible=preview?.input===host.trim()&&preview?.revision===managed?.revision?preview:null;
  return <>
    <section className="panel"><div className="section-heading"><h3>{t.gatewayCurrent}</h3><span className="badge">{info?.mode==='dashboard'?t.ctrlManaged:t.operatorManaged}</span></div>
      {error?<p role="status" className="warn">{t.gatewayUnavailable}</p>:info?<dl className="settings-list"><div><dt>{t.gatewayHostname}</dt><dd dir="ltr">{info.hostname}</dd></div><div><dt>{t.gatewayAddress}</dt><dd dir="ltr">{info.address}</dd></div><div><dt>{t.aliasesLabel}</dt><dd dir="ltr">{info.aliases?.length?info.aliases.join(", "):t.noAliases}</dd></div><div><dt>{t.ipv6Address}</dt><dd dir="ltr">{info.addressIPv6||t.notEnabled}</dd></div><div><dt>{t.certificateMode}</dt><dd>{t['mode_'+info.certificateMode]||t.operatorManaged}</dd></div><div><dt>{t.certificateStatus}</dt><dd><span className={info.certificate.state==='valid'?'badge':'warn'}>{t['cert_'+info.certificate.state]||info.certificate.state}</span></dd></div>{info.certificate.issuer&&<div><dt>{t.certificateIssuer}</dt><dd>{info.certificate.issuer}</dd></div>}{info.certificate.expires&&<div><dt>{t.certificateExpires}</dt><dd>{new Date(info.certificate.expires).toLocaleString(language)}</dd></div>}</dl>:<p className="muted">{t.busy}</p>}
      <p className="muted">{t.certDetail}</p>
    </section>
    {info?.mode==='dashboard'&&<DashboardGatewayControl managed={managed} t={t} language={language} onUnauthorized={onUnauthorized}/>}
    <section className="panel"><h3>{t.gatewayPreview}</h3><p className="muted">{t.gatewayPreviewDetail}</p>
      {managed&&info?<form onSubmit={check}><label htmlFor="gateway-host">{t.gatewayHostname}</label><div className="row"><input id="gateway-host" dir="ltr" maxLength={253} value={host} onChange={e=>setHost(e.target.value)} placeholder="dns.example.net" required spellCheck={false} autoComplete="off"/><button className="button secondary" id="gateway-preview" disabled={busy}>{t.previewButton}</button></div></form>:<p className="muted">{t.gatewayManagedOnly}</p>}
      {message&&<p role="status" className="warn">{t[message]}</p>}
      {visible&&<div id="gateway-preview-result" className="inset"><h4 dir="ltr">{visible.hostname}</h4><p className={visible.policyCompatible?'':'warn'}>{visible.policyCompatible?t.gatewayCompatible:t.gatewayConflict}</p><ol className="checklist"><li>{t.gatewayDNS}: <strong dir="ltr">{visible.address}</strong></li><li>{t.gatewayOwnership}</li><li>{t.gatewayCertCheck}</li><li>{t.gatewayCutover}</li></ol><p className="muted">{t.gatewayNotApplied}</p></div>}
    </section>
    {info?.mode!=='dashboard'&&<section className="panel"><h3>{t.certificateManagement}</h3><p className="muted">{t.certificateManagementDetail}</p><p>{t.certificateInstructions}</p><pre className="command-block">smartdns-gateway gateway-check HOSTNAME PUBLIC_IPV4 CERT_PEM KEY_PEM</pre><p className="muted">{t.certificateOperatorNote}</p></section>}
  </>;
}
