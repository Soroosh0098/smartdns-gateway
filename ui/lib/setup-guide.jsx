import {useState} from 'react';
import {CopyButton, Tutorial} from './components';
export function SetupGuide({config,t}) {
 const [platform,setPlatform]=useState('android');
 const guide=t.guides[platform];
 return <section className="panel guide-panel" aria-labelledby="guide-title"><div className="section-heading"><div><p className="eyebrow">{t.setupKicker}</p><h2 id="guide-title">{t.setupTitle}</h2><p className="muted">{t.setupDetail}</p></div><span className="badge">{t.noVPN}</span></div>
  <fieldset className="platform-picker"><legend>{t.choosePlatform}</legend>{Object.keys(t.guides).map(key=><label className={'platform-option '+(key===platform?'selected':'')} key={key}><input type="radio" name="platform" value={key} checked={platform===key} onChange={()=>setPlatform(key)}/><span><strong>{t.guides[key].name}</strong><small>{t.guides[key].transport}</small></span></label>)}</fieldset>
  <div className="guide-content"><h3>{guide.name} · {guide.transport}</h3><ol className="guide-steps">{guide.steps.map((step,i)=><li key={i}><span className="step-number">{i+1}</span><span>{step}</span></li>)}</ol><p className="muted">{guide.note}</p>
   {config&&platform!=='browser'&&<div className="setup-value"><div><span className="eyebrow">{platform==='android'?t.serverHostname:t.serverAddress}</span><strong dir="ltr">{platform==='android'?config.hostname:config.address}</strong></div><CopyButton value={platform==='android'?config.hostname:config.address} label={t.copy} copied={t.copied}/></div>}
   {platform==='browser'&&config&&<pre className="command-block">https://{config.hostname}/dns-query/PRIVATE_DOH_CODE</pre>}
  </div>
  <Tutorial title={t.troubleTitle} steps={t.troubleSteps} warning={t.distinction}/>
 </section>;
}
