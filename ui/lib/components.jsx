import { useEffect, useRef, useState } from 'react';
export function useLanguage() {
  const [language, setLanguage] = useState('en');
  useEffect(() => {
    document.documentElement.lang = language;
    document.documentElement.dir = language === 'fa' ? 'rtl' : 'ltr';
  }, [language]);
  return [language, () => setLanguage(l => l === 'en' ? 'fa' : 'en')];
}
export function ThemeToggle() {
 const [theme,setTheme]=useState('system');
 useEffect(()=>{try{const saved=localStorage.getItem('smartdns-theme');if(saved==='light'||saved==='dark')setTheme(saved);}catch{}},[]);
 useEffect(()=>{if(theme==='system'){delete document.documentElement.dataset.theme;}else{document.documentElement.dataset.theme=theme;}try{localStorage.setItem('smartdns-theme',theme);}catch{}},[theme]);
 return <button type="button" className="button secondary theme-toggle" aria-label="Change theme" title={theme} onClick={()=>setTheme(old=>old==='system'?'light':old==='light'?'dark':'system')}><span aria-hidden="true">{theme==='dark'?'☾':theme==='light'?'☀':'◐'}</span></button>;
}
export function Header({ title, subtitle, link, linkLabel, language, toggle }) {
  return <header className="header"><div className="brand-group"><GatewayMark/><div><p className="eyebrow brand">SMARTDNS GATEWAY</p><h1>{title}</h1><p className="muted subtitle">{subtitle}</p></div></div><nav className="actions"><ThemeToggle/><a className="nav-link" href={link}>{linkLabel}</a><button type="button" className="button secondary" onClick={toggle} aria-label="Change language">{language === 'fa' ? 'English' : 'فارسی'}</button></nav></header>;
}
export function CopyButton({ value, label, copied, failed }) {
  const [state, setState] = useState('');
  useEffect(() => { setState(''); }, [value]);
  const copy = async () => {
    try { await navigator.clipboard.writeText(value); setState(copied); }
    catch { setState(failed || label); }
  };
  return <button type="button" className="button secondary small-button" onClick={copy} disabled={!value} aria-label={label}>{state || label}</button>;
}

export function GatewayMark({className='gateway-mark'}) {
  return <svg className={className} viewBox="0 0 64 64" aria-hidden="true"><rect width="64" height="64" rx="17" fill="#141b36"/><path d="M32 9 50 19v20L32 51 14 39V19Z" fill="none" stroke="#7cf5ce" strokeWidth="3.5" strokeLinejoin="round"/><path d="m22 34 8-14 3 12 9-5-8 16-3-13Z" stroke="#7cf5ce" strokeWidth="2.5" strokeLinejoin="round" fill="#7cf5ce"/><circle cx="50" cy="19" r="4" fill="#a8a7ff"/><circle cx="14" cy="39" r="4" fill="#a8a7ff"/></svg>;
}
export function Toast({text,kind='info',dismiss='Dismiss'}) {
 const [visible,setVisible]=useState(false);
 useEffect(()=>{if(!text){setVisible(false);return;}setVisible(true);const timer=setTimeout(()=>setVisible(false),5000);return()=>clearTimeout(timer)},[text]);
 if(!text||!visible)return null;
 return <aside className={'toast toast-'+kind} role="status"><span className="toast-icon" aria-hidden="true">{kind==='success'?'✓':kind==='error'?'!':'i'}</span><span>{text}</span><button type="button" className="icon-button" aria-label={dismiss} onClick={()=>setVisible(false)}>×</button></aside>;
}
export function Tutorial({title,steps,warning}) {
 return <details className="tutorial"><summary><span className="tutorial-icon" aria-hidden="true">?</span><strong>{title}</strong></summary><ol>{steps.map((step,i)=><li key={i}>{step}</li>)}</ol>{warning&&<p className="muted">{warning}</p>}</details>;
}

export function Modal({open,title,description,onClose,closeLabel='Close',busy=false,children,id}) {
 const ref=useRef(null);
 const previous=useRef(null);
 useEffect(()=>{
  const dialog=ref.current;if(!dialog)return;
  if(open&&!dialog.open){previous.current=document.activeElement;dialog.showModal();}
  else if(!open&&dialog.open){dialog.close();if(previous.current?.getClientRects().length)previous.current.focus();}
 },[open]);
 return <dialog id={id} ref={ref} className="modal" aria-labelledby={id+'-title'} onCancel={e=>{e.preventDefault();if(!busy)onClose();}}><div className="modal-heading"><div><h2 id={id+'-title'}>{title}</h2><p className="muted">{description}</p></div><button type="button" className="icon-button" disabled={busy} aria-label={closeLabel} onClick={onClose}>×</button></div><div className="modal-body">{children}</div></dialog>;
}
export function MultiSelect({label,options,values,onChange,id,allLabel,selectedLabel}) {
 return <details className="multi-select" id={id}><summary aria-label={label}>{values.length?selectedLabel+' ('+values.length+')':allLabel}</summary><div className="multi-options"><button type="button" className="button secondary small-button" onClick={()=>onChange([])}>{allLabel}</button>{options.map(([value,name])=><label className="check-label" key={value}><input type="checkbox" checked={values.includes(value)} onChange={e=>onChange(e.target.checked?[...values,value]:values.filter(v=>v!==value))}/>{name}</label>)}</div></details>;
}
