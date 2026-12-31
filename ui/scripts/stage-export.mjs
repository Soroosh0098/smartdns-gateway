import fs from 'node:fs';
import path from 'node:path';

const [destination, commit, dirty] = process.argv.slice(2);
if (!destination || !/^[0-9a-f]{40}$/.test(commit) || !['clean','dirty'].includes(dirty)) throw Error('A new staging directory and source revision are required.');
const source = path.resolve('out');
const pages = ['index.html', 'admin.html', '404.html'];
const safe = name => /^[a-zA-Z0-9_.-]+$/.test(name) && name !== '.' && name !== '..' && !name.startsWith('.');
const assets = [];
function walk(dir,base='') {
  for (const entry of fs.readdirSync(dir,{withFileTypes:true})) {
    if (!safe(entry.name) || entry.isSymbolicLink()) throw Error('Unsafe exported asset.');
    const relative=path.posix.join(base,entry.name);
    if(entry.isDirectory()) walk(path.join(dir,entry.name),relative);
    else if(entry.isFile() && /\.(js|css)$/.test(entry.name)) assets.push(relative);
    else throw Error('Unexpected non-static asset in export.');
  }
}
walk(path.join(source,'_next/static'));
const assetSet=new Set(assets.map(x=>'/_next/static/'+x));
if (!assets.length||assets.length>220) throw Error('Unexpected static asset count.');
for (const name of pages) {
  const html=fs.readFileSync(path.join(source,name),'utf8');
  // Next's Pages Router with webpack emits external executable scripts and
  // a non-executable __NEXT_DATA__ JSON block; never relax production CSP.
  for (const match of html.matchAll(/<script\b([^>]*)>([\s\S]*?)<\/script>/gi)) {
    const [,attrs,body]=match;
    const src=attrs.match(/\bsrc=["']([^"']+)["']/i)?.[1];
    if(src) { if(!assetSet.has(src)||body.trim()) throw Error('Unapproved script asset.'); }
    else if(/\btype=["']application\/json["']/i.test(attrs)&&/\bid=["']__NEXT_DATA__["']/i.test(attrs)){JSON.parse(body);}
    else throw Error('Executable inline script is incompatible with the gateway CSP.');
  }
  if (/<style\b|\sstyle\s*=|\son[a-z]+\s*=/i.test(html)) throw Error('Unexpected inline CSS or event handler.');
  for(const match of html.matchAll(/<link\b([^>]*)>/gi)){
    const href=match[1].match(/\bhref=["']([^"']+)["']/i)?.[1];
    if(href?.startsWith('/_next/')&&!assetSet.has(href))throw Error('Missing stylesheet/preload asset.');
    if(href&&/^https?:/i.test(href))throw Error('External asset not allowed.');
  }
}
fs.mkdirSync(destination,{mode:0o700});
for(const p of pages) fs.copyFileSync(path.join(source,p),path.join(destination,p));
for(const a of assets){
 const target=path.join(destination,'_next/static',a);
 fs.mkdirSync(path.dirname(target),{recursive:true});
 fs.copyFileSync(path.join(source,'_next/static',a),target);
}
// Retain exact notices for first-party JS dependencies and Next's embedded
// distribution dependencies. Including compiled build-only notices is deliberate.
const notices=[];
function licenseFile(p){const data=fs.readFileSync(p,'utf8');notices.push('--- '+p.replace(/^node_modules\//,'')+' ---\n'+data);}
for(const p of ['node_modules/next/license.md','node_modules/react/LICENSE','node_modules/react-dom/LICENSE','node_modules/scheduler/LICENSE'])licenseFile(p);
function scanLicenses(dir){
 for(const e of fs.readdirSync(dir,{withFileTypes:true}).sort((a,b)=>a.name.localeCompare(b.name))){
  const p=path.join(dir,e.name);
  if(e.isDirectory())scanLicenses(p);
  else if(e.isFile()&&/^(license|licence|notice)(\.|$)/i.test(e.name))licenseFile(p);
 }
}
scanLicenses('node_modules/next/dist/compiled');
const notice=notices.join('\n\n');
if(Buffer.byteLength(notice)>2*1024*1024)throw Error('Frontend notices exceed release limit.');
fs.writeFileSync(path.join(destination,'third-party-notices.txt'),notice);
fs.writeFileSync(path.join(destination,'.smartdns-next-export'),commit+' '+dirty+'\n');
console.log('Verified and staged '+pages.length+' static pages, '+assets.length+' local runtime assets, and frontend notices.');
