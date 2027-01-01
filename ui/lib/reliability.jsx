function rateSeries(samples,key) {
 const result=[];
 for(let i=1;i<samples.length;i++){
  const a=samples[i-1],b=samples[i];
  const elapsed=(Date.parse(b.sampledAt)-Date.parse(a.sampledAt))/1000;
  if(a.startedAt===b.startedAt&&elapsed>0&&Number.isFinite(b[key])&&Number.isFinite(a[key])&&b[key]>=a[key])
   result.push((b[key]-a[key])/elapsed);
 }
 return result;
}
function Sparkline({values,label,language}) {
 const safe=values.filter(x=>Number.isFinite(x)&&x>=0);
 const max=Math.max(1,...safe);
 const points=safe.map((n,i)=>[12+(safe.length===1?150:276*i/(safe.length-1)),88-72*n/max].join(',')).join(' ');
 const latest=safe.length?new Intl.NumberFormat(language,{maximumFractionDigits:2}).format(safe.at(-1)):'—';
 return <article className="chart-card"><span className="metric-label">{label}</span><strong dir="ltr">{latest}</strong><svg className="sparkline" viewBox="0 0 300 100" role="img" aria-label={label+': '+latest}><path d="M12 88H288M12 52H288M12 16H288" className="chart-grid"/>{safe.length>1&&<polyline points={points} className="chart-line"/>}{safe.length===1&&<circle cx="162" cy={88-72*safe[0]/max} r="4" className="chart-dot"/>}</svg><span className="muted small-print">{safe.length}</span></article>;
}
export function Reliability({status,samples,live,setLive,t,language}) {
 const bytes=samples.filter(x=>Number.isFinite(x.runtimeMemoryBytes)).map(x=>x.runtimeMemoryBytes/1048576);
 const cert=status.certificate;
 const resolution=status.resolution;
 const cacheTotal=(status.cache?.hits||0)+(status.cache?.misses||0);
 const fmt=new Intl.NumberFormat(language,{maximumFractionDigits:2});
 return <section className="panel reliability"><div className="section-heading"><div><h3>{t.reliabilityTitle}</h3><p className="muted">{t.reliabilityDetail}</p></div><button id="live-sampling" className={'button '+(live?'':'secondary')} type="button" aria-pressed={live} onClick={()=>setLive(!live)}>{live?t.pauseSampling:t.startSampling}</button></div>
  <div className="chart-grid-cards"><Sparkline values={rateSeries(samples,'queries')} label={t.queryRate} language={language}/><Sparkline values={rateSeries(samples,'upstreamFailures')} label={t.failedRate} language={language}/><Sparkline values={bytes} label={t.runtimeMemory+' (MiB)'} language={language}/></div>
  <p className="muted small-print">{t.inSessionOnly}</p>
  {resolution&&<div className="inset"><h3>{t.resolutionHealth}</h3><p className="muted small-print">{t.resolutionDetail}</p><dl className="settings-list"><div><dt>{t.resolutionSamples}</dt><dd>{fmt.format(resolution.samples)}</dd></div><div><dt>{t.averageLatency}</dt><dd dir="ltr">{resolution.samples?fmt.format(resolution.averageMillis)+' ms':'—'}</dd></div><div><dt>{t.p95Latency}</dt><dd dir="ltr">{resolution.p95Overflow?'> 6000 ms':resolution.p95UpperMillis!=null?'≤ '+fmt.format(resolution.p95UpperMillis)+' ms':'—'}</dd></div><div><dt>{t.cacheHitRatio}</dt><dd dir="ltr">{cacheTotal?fmt.format((status.cache.hits/cacheTotal)*100)+'%':'—'}</dd></div><div><dt>{t.resolutionErrors}</dt><dd>{fmt.format(resolution.serverFailures)}</dd></div><div><dt>{t.resolutionRefused}</dt><dd>{fmt.format(resolution.refused)}</dd></div><div><dt>{t.resolutionBusy}</dt><dd>{fmt.format(resolution.busy)}</dd></div><div><dt>{t.upstreamCapacity}</dt><dd dir="ltr">{resolution.activeUpstream} / {resolution.upstreamCapacity}</dd></div></dl></div>}

  {cert&&<div className={'inset '+(cert.state==='valid'?'':'warn')}><strong>{t.certificateStatus}: {t['cert_'+cert.state]||cert.state}</strong>{cert.expires&&<p>{t.certificateExpires}: {new Date(cert.expires).toLocaleString(language)}</p>}</div>}
  <h3 className="upstream-heading">{t.upstreamHealth}</h3><p className="muted">{t.upstreamDetail}</p>
  <div className="table-wrap"><table><thead><tr><th>{t.endpoint}</th><th>{t.transportLabel}</th><th>{t.attemptsLabel}</th><th>{t.success}</th><th>{t.failed}</th><th>{t.averageLatency}</th><th>{t.lastSuccess}</th></tr></thead><tbody>{(status.upstreamHealth||[]).map((u,i)=><tr key={u.endpoint+':'+i}><td dir="ltr">{u.endpoint}</td><td>{u.transport==='tcp-tls'?'DoT':'UDP/TCP'}</td><td>{fmt.format(u.attempts)}</td><td>{fmt.format(u.successes)}</td><td className={u.failures?'warn':''}>{fmt.format(u.failures)}</td><td>{u.successes+u.failures?fmt.format(u.averageMillis)+' ms':'—'}</td><td>{u.lastSuccess?new Date(u.lastSuccess).toLocaleTimeString(language):'—'}</td></tr>)}{!(status.upstreamHealth||[]).length&&<tr><td colSpan="7">{t.noSamples}</td></tr>}</tbody></table></div>
 </section>;
}
