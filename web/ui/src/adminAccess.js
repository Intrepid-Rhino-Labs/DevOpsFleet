// Who may reach the relay host's own SSH: the relay's /api/admin-access. Allowing an address takes the
// signed-in admin's passkey; removing one doesn't.
import { credentialJSON, requestOptions } from './auth.js';

async function call(method, path, body) {
  const res = await fetch(path, {
    method,
    headers: method === 'GET' ? {} : { 'X-Fleet-Request': '1', ...(body === undefined ? {} : { 'Content-Type': 'application/json' }) },
    body: body === undefined ? undefined : typeof body === 'string' ? body : JSON.stringify(body),
    cache: 'no-store',
  });
  const text = await res.text();
  let data = null;
  try {
    data = text ? JSON.parse(text) : null;
  } catch {}
  if (!res.ok) throw Object.assign(new Error(data?.error || `HTTP ${res.status}`), { status: res.status });
  return data;
}

// { enabled, port, you, you_allowed, entries: [{ip, label, by, at, expires, host}], macs: [{id, label, ip}] }
export const getAdminAccess = () => call('GET', '/api/admin-access');

// duration: '1h' | '6h' | '24h' | 'always'. Asks for a passkey (Touch ID) along the way.
export async function allowAddress({ ip, label, duration }) {
  const opts = await call('POST', '/api/admin-access/begin', { ip, label, duration });
  const cred = await navigator.credentials.get({ publicKey: requestOptions(opts.publicKey) });
  return call('POST', '/api/admin-access/finish', JSON.stringify(credentialJSON(cred)));
}

export const removeAddress = ip => call('DELETE', `/api/admin-access/${encodeURIComponent(ip)}`);

export const DURATIONS = [
  { value: '1h', label: '1 hour' },
  { value: '6h', label: '6 hours' },
  { value: '24h', label: '24 hours' },
  { value: 'always', label: 'Always' },
];
