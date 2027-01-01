import {useState} from 'react';
import {CopyButton, Tutorial} from './components';
import {deviceGuidesEN,deviceGuidesFA} from './device-guides';
export function SetupGuide({config,t,personal}) {
 const [platform,setPlatform]=useState('android'),[search,setSearch]=useState('');
 const guides=t.guideLanguage==='fa'?deviceGuidesFA:deviceGuidesEN;
 const guide=guides[platform];
 const filtered=Object.keys(guides).filter(k=>[k,guides[k].name,guides[k].category,guides[k].transport].join(' ').toLowerCase().includes(search.trim().toLowerCase()));
 const value=guide.target==='hostname'?config?.hostname:guide.target==='address'?config?.address:personal?.dohUrl;
 return <section className="panel guide-panel" aria-labelledby="guide-title"><div className="section-heading"><div><p className="eyebrow">{t.setupKicker}</p><h2 id="guide-title">{t.setupTitle}</h2><p className="muted">{t.setupDetail}</p></div><span className="badge">{t.noVPN}</span></div>
  <label htmlFor="guide-search">{t.guideSearch}</label><input id="guide-search" className="guide-search" value={search} onChange={e=>setSearch(e.target.value)} placeholder={t.guideSearch}/>
  <fieldset className="platform-picker"><legend>{t.choosePlatform}</legend>{filtered.map(key=><label className={'platform-option '+(key===platform?'selected':'')} key={key}><input type="radio" name="platform" value={key} checked={platform===key} onChange={()=>setPlatform(key)}/><span><strong>{guides[key].name}</strong><small>{guides[key].transport}</small></span></label>)}</fieldset>
  {!filtered.length&&<p className="guide-empty">{t.guideNoMatch}</p>}
  <div className="guide-content"><div className="guide-platform-meta"><span className="badge">{guide.category}</span><span className="badge">{guide.transport}</span></div><h3>{guide.name}</h3>
   {config&&guide.target!=='doh'&&<div className="setup-value"><div><span className="eyebrow">{guide.target==='hostname'?t.serverHostname:t.serverAddress}</span><strong dir="ltr">{value}</strong></div><CopyButton value={value} label={t.copy} copied={t.copied}/></div>}
   {guide.target==='doh'&&config&&<div className="guide-command"><pre className="command-block" dir="ltr">{value||'https://'+config.hostname+'/dns-query/PRIVATE_DOH_CODE'}</pre>{value&&<CopyButton value={value} label={t.copy} copied={t.copied}/>}</div>}
   <h4>{t.guideSteps}</h4><ol className="guide-steps">{guide.steps.map((step,i)=><li key={i}><span className="step-number">{i+1}</span><span>{step}</span></li>)}</ol><p className="muted">{guide.note}</p>
   <div className="guide-verify"><h4>{t.guideVerify}</h4><p>{guide.verify}</p>{guide.command&&<div className="guide-command"><pre dir="ltr">{guide.command}</pre><CopyButton value={guide.command} label={t.copy} copied={t.copied}/></div>}</div>
   <div className="guide-rollback"><h4>{t.guideRollback}</h4><p>{guide.rollback}</p></div>
   {guide.source&&<a className="guide-source" href={guide.source} target="_blank" rel="noreferrer noopener">{t.guideVendor}</a>}
  </div>
  <Tutorial title={t.troubleTitle} steps={t.troubleSteps} warning={t.distinction}/>
 </section>;
}
