import { useState } from 'react';
import { CopyButton } from './components';

export function ClientQR({matrix,label}) {
 if(!Array.isArray(matrix)||matrix.length<20||matrix.length>177||!matrix.every(row=>Array.isArray(row)&&row.length===matrix.length&&row.every(v=>typeof v==='boolean')))return null;
 const path=matrix.flatMap((row,y)=>row.map((v,x)=>v?'M'+x+' '+y+'h1v1h-1z':'')).join('');
 return <svg className="client-qr" role="img" aria-label={label} viewBox={'0 0 '+matrix.length+' '+matrix.length} shapeRendering="crispEdges"><rect width={matrix.length} height={matrix.length} fill="white"/><path d={path} fill="#111827"/></svg>;
}
export function ClientSharing({share,t,id,qr=true}) {
 const [format,setFormat]=useState('plain'),[notice,setNotice]=useState('');
 if(!share?.codes)return null;
 const pairs=[['activation',t.activationLabel,share.codes.activation,'activationCode'],['doh',t.dohLabel,share.codes.doh,'dohCode'],['url',t.dohURL,share.dohUrl,'dohURL'],['link',t.privateLink,share.link,'clientLink']];
 const line=(label,value)=>label+': '+(format==='telegram'?'\x60'+value+'\x60':value);
 function qrFile(){
  const m=share.qr;if(!Array.isArray(m)||!m.length||m.length>177)return null;
  const canvas=document.createElement('canvas'),scale=8;canvas.width=canvas.height=m.length*scale;
  const ctx=canvas.getContext('2d');if(!ctx)return null;
  ctx.fillStyle='#fff';ctx.fillRect(0,0,canvas.width,canvas.height);ctx.fillStyle='#111827';
  m.forEach((row,y)=>row.forEach((v,x)=>{if(v)ctx.fillRect(x*scale,y*scale,scale,scale);}));
  const bytes=Uint8Array.from(atob(canvas.toDataURL('image/png').split(',')[1]),c=>c.charCodeAt(0));
  return new File([bytes],'smartdns-client-qr.png',{type:'image/png'});
 }
 function downloadQR(){try{const file=qrFile();if(!file)return;const url=URL.createObjectURL(file),a=document.createElement('a');a.href=url;a.download=file.name;a.click();setTimeout(()=>URL.revokeObjectURL(url),2000);}catch{setNotice(t.copyFailed);}}
 async function shareQR(){try{const file=qrFile();if(!file)return;if(navigator.canShare?.({files:[file]})){await navigator.share({files:[file]});setNotice(t.shared);}else downloadQR();}catch(e){if(e.name!=='AbortError')setNotice(t.copyFailed);}}
 const all=[id? t.clientName+': '+id:'',...pairs.map(([,label,value])=>line(label,value))].filter(Boolean).join('\n');
 async function shareAll(){try{await navigator.share({text:all});setNotice(t.shared);}catch(e){if(e.name!=='AbortError')setNotice(t.copyFailed);}}
 return <div id="codeBox" className="client-sharing">
  <p className="warn">{t.shareWarning}</p>
  {qr&&share.qr&&<div className="client-qr-box"><ClientQR matrix={share.qr} label={t.privateQR}/><div><h3>{t.privateQR}</h3><p className="muted">{t.qrClientHelp}</p><div className="actions"><CopyButton value={share.link} label={t.copyLink} copied={t.copied} failed={t.copyFailed}/><button type="button" className="button secondary small-button" onClick={downloadQR}>{t.downloadQR}</button><button type="button" className="button small-button" onClick={shareQR}>{t.shareQR}</button></div></div></div>}
  <fieldset className="segmented"><legend>{t.copyFormat}</legend><label><input type="radio" name="copy-format" checked={format==='plain'} onChange={()=>setFormat('plain')}/>{t.normalCopy}</label><label><input type="radio" name="copy-format" checked={format==='telegram'} onChange={()=>setFormat('telegram')}/>{t.telegramCopy}</label></fieldset>
  {pairs.map(([key,label,value,elementId])=><div key={key} className="share-field"><div className="section-heading"><strong>{label}</strong><div className="actions"><CopyButton value={value} label={t.rawCopy} copied={t.copied} failed={t.copyFailed}/><CopyButton value={line(label,value)} label={t.copy} copied={t.copied} failed={t.copyFailed}/></div></div><pre id={elementId} dir="ltr">{value}</pre></div>)}
  <div className="actions"><CopyButton value={all} label={t.copyAll} copied={t.copied} failed={t.copyFailed}/>{typeof navigator!=='undefined'&&typeof navigator.share==='function'&&<button type="button" className="button secondary" onClick={shareAll}>{t.shareAll}</button>}</div><p role="status">{notice}</p>
 </div>;
}
