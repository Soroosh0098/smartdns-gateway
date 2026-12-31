import { useEffect, useState } from 'react';
export function useLanguage() {
  const [language, setLanguage] = useState('en');
  useEffect(() => {
    document.documentElement.lang = language;
    document.documentElement.dir = language === 'fa' ? 'rtl' : 'ltr';
  }, [language]);
  return [language, () => setLanguage(l => l === 'en' ? 'fa' : 'en')];
}
export function Header({ title, subtitle, link, linkLabel, language, toggle }) {
  return <header className="header"><div className="brand-group"><span className="brand-icon" aria-hidden="true">⌁</span><div><p className="eyebrow brand">SMARTDNS GATEWAY</p><h1>{title}</h1><p className="muted subtitle">{subtitle}</p></div></div><nav className="actions"><a className="nav-link" href={link}>{linkLabel}</a><button type="button" className="button secondary" onClick={toggle} aria-label="Change language">{language === 'fa' ? 'English' : 'فارسی'}</button></nav></header>;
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
