import http from 'node:http';
import fs from 'node:fs/promises';
import path from 'node:path';
import crypto from 'node:crypto';

const root=path.resolve('../site');
const admin='e'.repeat(64), activation='a'.repeat(64);
let state;
const policyKeys=['domains','directHosts','relayHosts','directSuffixes','denyHosts','denySuffixes'];
function rulesFrom(s){return Object.fromEntries(policyKeys.map(k=>[k,[...(s[k]||[])]]));}
function ruleDecision(host,rules){
 host=host.toLowerCase().replace(/\.$/,'');
 if(host==='dns.example.net'||host.endsWith('.dns.example.net'))return {action:'protected',ruleType:'gateway',match:''};
 for(const [key,action,typ,suffix] of [['denyHosts','deny','denyHost',false],['denySuffixes','deny','denySuffix',true],['directHosts','direct','directHost',false],['directSuffixes','direct','directSuffix',true],['relayHosts','relay','relayHost',false],['domains','relay','relaySuffix',true]]){
  const found=(rules[key]||[]).map(x=>x.toLowerCase().replace(/^\./,'').replace(/\.$/,'')).filter(x=>host===x||(suffix&&host.endsWith('.'+x))).sort((a,b)=>b.length-a.length)[0];
  if(found)return {action,ruleType:typ,match:found};
 }
 return {action:'direct',ruleType:'default',match:''};
}
function reset(){
 state={active:false,revision:1,adblock:{available:true,enabled:false,entries:102126,skipped:5,sha256:'f'.repeat(64),exceptions:[],blocked:0},domains:['example.org'],directHosts:['www.example.org'],relayHosts:[],directSuffixes:[],denyHosts:[],denySuffixes:[],policyHistory:[],devices:['phone'],access:[],writes:true,managed:true,audit:[{revision:1,action:'initialize',at:'2026-01-01T00:00:00Z'}],codes:new Map(),counter:0,probes:new Map(),observe:false,probeRequests:0,sessions:new Set()};
}
reset();
function json(res,status,data){res.writeHead(status,{'Content-Type':'application/json','Cache-Control':'no-store'});res.end(JSON.stringify(data));}
async function body(req){let s='';for await(const chunk of req)s+=chunk;return JSON.parse(s||'{}');}
const types={'.html':'text/html; charset=utf-8','.js':'application/javascript','.css':'text/css'};
const csp="default-src 'self'; connect-src 'self' https://*.probe.localhost; style-src 'self'; script-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'";
http.createServer(async(req,res)=>{
 try{
  const url=new URL(req.url,'http://localhost:32119'),p=url.pathname;
  res.setHeader('Content-Security-Policy',csp);res.setHeader('Cache-Control','no-store');res.setHeader('X-Content-Type-Options','nosniff');
  if(p==='/__fixture/observe'){state.observe=true;return json(res,200,{ok:true});}
  if(p==='/__fixture/probes'){return json(res,200,{requests:state.probeRequests});}
  if(p==='/__fixture/reset'){reset();return json(res,200,{ok:true});}
  if(p==='/__fixture/dashboard'){state.control=true;state.gateway={generation:1,hostname:'dns.example.net',address:'203.0.113.10',addressIPv6:'',aliases:[],certificateMode:'automatic',leaseSeconds:21600,cacheSize:1024,cacheTtlSeconds:600,upstreams:'tls://1.1.1.1:853#one.one.one.one'};state.worker={online:true,pending:false};state.backup={available:true,hostRecoveryEnabled:true,settings:{enabled:true,intervalHours:24,retain:14},archives:[]};state.backupWorker={online:true,pending:false};return json(res,200,{ok:true});}
  if(p==='/__fixture/mark'){const b=await body(req);if(!state.probes.has(b.token))return json(res,400,{ok:false});state.probeRequests++;if(state.observe)state.probes.set(b.token,true);return json(res,200,{ok:true});}
  if(p==='/__fixture/advance'){state.revision++;state.domains=['updated.example.net'];return json(res,200,{ok:true});}
  if(p==='/__fixture/read-only'){state.writes=false;return json(res,200,{ok:true});}
  if(p==='/__fixture/legacy'){state.managed=false;return json(res,200,{ok:true});}
  if(p==='/api/favicon.svg'){res.writeHead(200,{'Content-Type':'image/svg+xml'});return res.end('<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 16 16"><rect width="16" height="16" fill="navy"/></svg>');}
  if(p==='/api/onboarding.png'){res.writeHead(200,{'Content-Type':'image/png'});return res.end(Buffer.from('iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVQIHWP4z8DwHwAFgAI/ScLttAAAAABJRU5ErkJggg==','base64'));}
  if(p==='/api/client/share'){const b=await body(req);const id=[...state.codes].find(([,v])=>v.activation===b.code)?.[0];if(!id)return json(res,403,{ok:false});const a=state.access.find(x=>x.id===id)||{};const codes=state.codes.get(id);return json(res,200,{profile:{device:id,label:a.label,expiresAt:a.expiresAt,active:false},share:{codes,link:'https://dns.example.net/#client='+codes.activation,dohUrl:'https://dns.example.net/dns-query/'+codes.doh}});}
  if(p==='/api/client/status'){const b=await body(req);if(b.code!==activation)return json(res,403,{ok:false});return json(res,200,{ok:true,profile:{device:'phone',label:'Example phone',active:state.active,leaseSeconds:state.active?21600:0,permanent:false,mode:'device'}});}
  if(p==='/api/config')return json(res,200,{hostname:'dns.example.net',address:'203.0.113.10',leaseSeconds:21600,adblockEnabled:state.adblock.enabled});
  if(p==='/api/access')return json(res,200,{active:state.active});
  if(p==='/api/activate'){const b=await body(req);if(b.code!==activation)return json(res,403,{ok:false});state.active=true;return json(res,200,{ok:true,leaseSeconds:21600,profile:{device:'phone',label:'Example phone',active:true,leaseSeconds:21600,permanent:false,mode:'device'}});}
  if(p==='/api/probe'&&req.method==='POST'){let token=(++state.counter).toString(16).padStart(32,'0');state.probes.set(token,false);return json(res,200,{token});}
  if(p==='/api/probe')return json(res,200,{connected:state.probes.get(url.searchParams.get('token'))===true});
  if(p.startsWith('/api/admin/')){
   const origin=process.env.SMARTDNS_BROWSER_BASE_URL || 'https://localhost:32120';
   const cookie=(req.headers.cookie||'').split(';').map(x=>x.trim()).find(x=>x.startsWith('__Host-smartdns-admin='))?.split('=')[1];
   if(p==='/api/admin/session'){
    if(req.headers.origin!==origin)return json(res,403,{error:'origin'});
    if(req.method==='POST'){
     const b=await body(req);if(b.code!==admin)return json(res,401,{error:'unauthorized'});
     if(cookie)state.sessions.delete(cookie);
     const session=crypto.randomBytes(32).toString('hex');state.sessions.add(session);
     res.setHeader('Set-Cookie','__Host-smartdns-admin='+session+'; Path=/; Secure; HttpOnly; SameSite=Strict');
     return json(res,200,{ok:true});
    }
    if(req.method==='DELETE'){
     state.sessions.delete(cookie);res.setHeader('Set-Cookie','__Host-smartdns-admin=; Path=/; Secure; HttpOnly; SameSite=Strict; Max-Age=0');
     return json(res,200,{ok:true});
    }
   }
   if(req.headers.authorization!=='Bearer '+admin){
    if(!cookie||!state.sessions.has(cookie))return json(res,401,{error:'unauthorized'});
    if(req.method!=='GET'&&req.headers.origin!==origin)return json(res,403,{error:'origin'});
   }
   if(p==='/api/admin/status')return json(res,200,{version:'0.16.0-dev',startedAt:'2026-01-01T00:00:00Z',sampledAt:new Date().toISOString(),heapBytes:1048576,runtimeMemoryBytes:10485760,goroutines:12,uptime:3600,deviceMode:true,devices:state.devices.map(id=>{const p=state.access.find(x=>x.id===id)||{};const active=!!p.staticIp&&!p.disabled;return {id,label:p.label,disabled:!!p.disabled,active,staticActive:active,permanent:active&&!p.staticUntil,expiresIn:0}}),activeNetworks:1,activeRelays:2,domainRules:state.domains.length+state.relayHosts.length,policyRules:policyKeys.reduce((n,k)=>n+state[k].length,0),denyRules:state.denyHosts.length+state.denySuffixes.length,upstreamMode:'tcp-tls',upstreamHealth:[{endpoint:'1.1.1.1:853',transport:'tcp-tls',attempts:10,successes:10,failures:0,averageMillis:12,lastSuccess:'2026-01-01T00:00:00Z'},{endpoint:'8.8.8.8:853',transport:'tcp-tls',attempts:0,successes:0,failures:0,averageMillis:0}],certificate:{state:'valid',expires:'2027-05-01T00:00:00Z'},upstreamSuccesses:10,upstreamFailures:0,httpRateLimited:0,probeRateLimited:0,activationRateLimited:0,queries:10,cache:{hits:3,misses:7,capacity:128,entries:4},resolution:{samples:10,averageMillis:4.2,p95UpperMillis:10,p95Overflow:false,serverFailures:0,refused:1,nxDomain:1,busy:0,activeUpstream:1,upstreamCapacity:64}});
    if(p==='/api/admin/session/revoke-all'&&req.method==='POST'){state.sessions.clear();return json(res,200,{revoked:1});}
    if(p==='/api/admin/releases'&&req.method==='GET')return json(res,200,{current:'0.21.0-dev',checkedAt:new Date().toISOString(),preview:{tag:'v1.0.0-rc.1',url:'https://github.com/Soroosh0098/smartdns-gateway/releases/tag/v1.0.0-rc.1',newer:true}});
   if(p.startsWith('/api/admin/dashboard/')){
    if(!state.control)return json(res,503,{error:'unavailable'});
    const result=(action,info)=>({id:'c'.repeat(32),action,ok:true,message:'Verified synthetic operation.',at:new Date().toISOString(),info});
    if(p==='/api/admin/dashboard/gateway'&&req.method==='GET')return json(res,200,{settings:state.gateway,worker:state.worker});
    if(p==='/api/admin/dashboard/audit'&&req.method==='GET')return json(res,200,{complete:true,events:[{id:'a'.repeat(32),action:'host-backup',at:new Date().toISOString(),revision:1,ok:true}]});
    if(p==='/api/admin/dashboard/backup'&&req.method==='GET')return json(res,200,{backup:state.backup,worker:state.backupWorker});
    if(p==='/api/admin/dashboard/gateway'&&req.method==='POST'){const b=await body(req);if(b.revision!==state.revision)return json(res,409,{});if(b.gateway)state.gateway={...b.gateway,generation:state.gateway.generation+1};state.worker.last=result(b.action);return json(res,202,{id:state.worker.last.id,queued:true});}
    if(p==='/api/admin/dashboard/backup'&&req.method==='POST'){const b=await body(req);if(b.revision!==state.revision)return json(res,409,{});if(b.action==='backup-settings')state.backup.settings=b.backup;if(b.action==='host-backup')state.backup.hostBundle={at:new Date().toISOString(),revision:state.revision,generation:1,bytes:10240,sha256:'synthetic'};if(b.action==='backup-now')state.backup.archives=[{name:'manual-20270101T010000.000000000Z-r1.sdbackup',revision:state.revision,at:new Date().toISOString(),bytes:1024}];state.backupWorker.last=result(b.action,b.action==='restore-preview'?{sourceRevision:1,targetRevision:state.revision,currentRules:2,restoredRules:2,currentClients:1,safetyArchive:'manual-safety.sdbackup'}:undefined);return json(res,202,{queued:true,id:state.backupWorker.last.id});}
    if(p==='/api/admin/dashboard/restore'){state.revision++;return json(res,200,{revision:state.revision,clientsRetained:1});}
    if(p==='/api/admin/dashboard/cache')return json(res,200,{cleared:3});
    if(p==='/api/admin/dashboard/adblock-refresh')return json(res,200,{entries:102126});
   }
   if(p==='/api/admin/gateway'&&req.method==='GET')return json(res,200,{hostname:'dns.example.net',address:'203.0.113.10',certificate:{state:'valid',issuer:'Test CA',expires:'2027-05-01T00:00:00Z'},mode:state.control?'dashboard':'operator',certificateMode:'automatic',managed:state.managed});
   if(p==='/api/admin/gateway/preview'&&req.method==='POST'&&state.managed){const b=await body(req);if(b.revision!==state.revision)return json(res,409,{error:'revision'});if(!/^[a-z0-9.-]+\.[a-z]+$/i.test(b.hostname))return json(res,400,{error:'hostname'});return json(res,200,{hostname:b.hostname.toLowerCase(),address:'203.0.113.10',revision:state.revision,changed:true,policyCompatible:b.hostname!=='example.org',dnsVerified:false,certificateVerified:false,applied:false});}
   if(!state.managed)return json(res,404,{error:'not enabled'});
   if(p==='/api/admin/management/client-share'){const b=await body(req),codes=state.codes.get(b.id);if(!codes)return json(res,404,{error:'legacy'});return json(res,200,{codes,link:'https://dns.example.net/#client='+codes.activation,dohUrl:'https://dns.example.net/dns-query/'+codes.doh,qr:Array.from({length:29},(_,r)=>Array.from({length:29},(_,c)=>(r+c)%2===0))});}
   if(p==='/api/admin/management')return json(res,200,{revision:state.revision,writeEnabled:state.writes,adblock:state.adblock,...rulesFrom(state),policyHistory:state.policyHistory.map(h=>({revision:h.revision,at:h.at,ruleCount:policyKeys.reduce((n,k)=>n+h.rules[k].length,0)})),devices:state.devices,audit:state.audit,access:state.access,defaultLeaseSeconds:21600,roamingPersistent:true});
   if(p==='/api/admin/management/adblock/preview'){const b=await body(req),hostname=b.hostname.toLowerCase(),listed=hostname==='ads.example.net'||hostname.endsWith('.ads.example.net'),excepted=state.adblock.exceptions.some(x=>hostname===x||hostname.endsWith('.'+x)),policyOverride=ruleDecision(hostname,rulesFrom(state)).ruleType!=='default';return json(res,200,{hostname,listed,excepted,policyOverride,enabled:state.adblock.enabled,wouldBlock:state.adblock.enabled&&listed&&!excepted&&!policyOverride});}
   if(p==='/api/admin/management/adblock'&&req.method==='PUT'){if(!state.writes)return json(res,403,{});const b=await body(req);if(b.revision!==state.revision)return json(res,409,{});state.adblock={...state.adblock,...b.adblock};state.revision++;return json(res,200,{revision:state.revision});}
   if(p==='/api/admin/management/policy/preview'){
    const b=await body(req);if(b.revision!==state.revision)return json(res,409,{error:'revision conflict'});
    const rules=b.rules||rulesFrom(state);
    return json(res,200,{revision:state.revision,draft:!!b.rules,...ruleDecision(b.hostname,rules)});
   }
   if(p==='/api/admin/management/policy/history'){
    const b=await body(req);if(b.revision!==state.revision)return json(res,409,{error:'revision conflict'});
    const h=state.policyHistory.find(h=>h.revision===b.restoreRevision);if(!h)return json(res,404,{error:'not found'});
    return json(res,200,{revision:state.revision,sourceRevision:h.revision,rules:h.rules});
   }
   if(!state.writes)return json(res,403,{error:'read only'});
   const b=await body(req);
   if(b.revision!==state.revision)return json(res,409,{error:'revision conflict'});
   state.revision++;
   if(p.endsWith('/device')){
    if(b.action==='share-import'){
     if(b.id!=='phone'||b.codes?.activation!==activation||b.codes?.doh!=='b'.repeat(64)){state.revision--;return json(res,400,{error:'wrong codes'});}
     state.codes.set(b.id,b.codes);return json(res,200,{revision:state.revision,codes:b.codes});
    }
    if(b.action==='access'){
     if(!state.devices.includes(b.id)||!b.access)return json(res,400,{error:'bad access'});
     state.access=state.access.filter(p=>p.id!==b.id);state.access.push({id:b.id,generation:state.revision,...b.access});
     state.audit.push({revision:state.revision,action:'access',deviceId:b.id,at:'2026-01-01T00:00:00Z'});
     return json(res,200,{revision:state.revision});
    }
    if(b.action==='add'){state.devices.push(b.id);if(b.access)state.access.push({id:b.id,generation:state.revision,...b.access,expiresAt:b.access.durationDays?Math.floor(Date.now()/1000)+b.access.durationDays*86400:b.access.expiresAt||0});}
    if(b.action==='renew'){state.access=state.access.map(p=>p.id===b.id?{...p,expiresAt:Math.max(p.expiresAt,Math.floor(Date.now()/1000))+b.access.durationDays*86400}:p);return json(res,200,{revision:state.revision});}
    if(b.action==='add'||b.action==='rotate')state.codes.set(b.id,{activation:'c'.repeat(64),doh:'d'.repeat(64)});
    if(b.action==='revoke'){state.codes.delete(b.id);state.devices=state.devices.filter(x=>x!==b.id);state.access=state.access.filter(p=>p.id!==b.id);}
    if(b.action==='rotate'){state.access=state.access.map(p=>p.id===b.id?{...p,staticIp:'',staticUntil:0,generation:state.revision}:p);}
    state.audit.push({revision:state.revision,action:b.action,deviceId:b.id,at:'2026-01-01T00:00:00Z'});
    return json(res,200,b.action==='revoke'?{revision:state.revision}:{revision:state.revision,codes:{activation:'c'.repeat(64),doh:'d'.repeat(64)}});
   }
   if(p.endsWith('/policy')){
    state.policyHistory.push({revision:b.revision,at:'2026-01-01T00:00:00Z',rules:rulesFrom(state)});
    for(const k of policyKeys)if(Array.isArray(b[k]))state[k]=b[k];
    state.policyHistory=state.policyHistory.slice(-5);
    return json(res,200,{revision:state.revision});
   }
  }
  if(p==='/admin'){res.writeHead(308,{Location:'/admin.html'});res.end();return;}
  if(p.startsWith('/api/'))return json(res,404,{error:'unknown'});
  const relative=p==='/'?'index.html':p.slice(1);
  if(relative.split('/').some(x=>x==='..'||x.startsWith('.')))return json(res,404,{error:'not found'});
  const requested=path.resolve(root,relative);
  if(requested!==root&&!requested.startsWith(root+path.sep))return json(res,404,{error:'not found'});
  try{const b=await fs.readFile(requested);res.writeHead(200,{'Content-Type':types[path.extname(requested)]||'application/octet-stream'});res.end(b);}
  catch{const b=await fs.readFile(path.join(root,'404.html'));res.writeHead(404,{'Content-Type':'text/html; charset=utf-8'});res.end(b);}
 }catch{if(!res.headersSent)json(res,500,{error:'fixture error'});else res.end();}
}).listen(32119,'localhost');
