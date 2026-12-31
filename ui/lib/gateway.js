// Same-origin client API. Admin requests use a Secure HttpOnly session cookie; raw codes never enter browser storage, URLs or logs.
export class GatewayError extends Error {
  constructor(status = 0) { super('Gateway request failed'); this.status = status; }
}
export async function api(path, { method = 'GET', body, token, signal } = {}) {
  if (!path.startsWith('/api/') || path.includes('\\')) throw new GatewayError();
  const headers = {};
  if (token) headers.Authorization = 'Bearer ' + token;
  if (body !== undefined) headers['Content-Type'] = 'application/json';
  let response;
  try {
    response = await fetch(path, { method, headers, body: body !== undefined ? JSON.stringify(body) : undefined, cache: 'no-store', credentials: path.startsWith('/api/admin/') ? 'same-origin' : 'omit', referrerPolicy: 'strict-origin', redirect: 'error', signal });
  } catch { throw new GatewayError(); }
  if (!response.ok) throw new GatewayError(response.status);
  try { return await response.json(); } catch { throw new GatewayError(response.status); }
}
function delay(ms, signal) {
  return new Promise((resolve, reject) => {
    if (signal.aborted) { reject(new GatewayError()); return; }
    const finish = () => { signal.removeEventListener('abort', abort); resolve(); };
    const timer = setTimeout(finish, ms);
    const abort = () => { clearTimeout(timer); signal.removeEventListener('abort', abort); reject(new GatewayError()); };
    signal.addEventListener('abort', abort, { once: true });
  });
}
export async function checkConnection(signal, {manual=false,onToken=()=>{}} = {}) {
  const { token } = await api('/api/probe', { method: 'POST', signal });
  if (typeof token !== 'string' || !/^[a-f0-9]{32}$/.test(token)) throw new GatewayError();
  const probePath = '/api/probe?token=' + encodeURIComponent(token);
  const initial = await api(probePath, { signal });
  if (initial.connected !== false) throw new GatewayError();
  if (manual) {
    onToken(token);
    for (let i=0;i<45;i++) {
      await delay(1000,signal);
      if ((await api(probePath,{signal})).connected===true) return true;
    }
    return false;
  }
  const controller = new AbortController();
  const abort = () => controller.abort();
  signal.addEventListener('abort', abort, { once: true });
  if (signal.aborted) abort();
  const timer = setTimeout(abort, 10000);
  // A DNS-only hint can help browsers that discard the failed HTTPS fetch. It
  // is never treated as proof; only the resolver-side observation counts.
  const hint = document.createElement('link');
  hint.rel='dns-prefetch'; hint.href='//'+token+'.probe.'+window.location.hostname;
  document.head.appendChild(hint);
  // Only a random probe token and this page's hostname. The fetch itself is
  // intentionally expected to fail after DNS resolution; never infer success from it.
  try {
    fetch('https://' + token + '.probe.' + window.location.hostname + '/', {
      mode: 'no-cors', cache: 'no-store', credentials: 'omit', redirect: 'error',
      referrerPolicy: 'no-referrer', signal: controller.signal,
    }).catch(() => {});
    for (let i = 0; i < 20; i++) {
      await delay(600, signal);
      const result = await api(probePath, { signal });
      if (result.connected === true) return true;
    }
    return false;
  } finally {
    hint.remove(); clearTimeout(timer); controller.abort(); signal.removeEventListener('abort', abort);
  }
}
