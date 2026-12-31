// A Fleet Terminal relay connected to a Fleet dashboard: the dashboard's side, and the keys made at the relay for it.

async function call(method, path, body) {
  const res = await fetch(path, {
    method,
    headers: method === 'GET' ? {} : { 'X-Fleet-Request': '1', 'Content-Type': 'application/json' },
    body: body && JSON.stringify(body),
    cache: 'no-store',
  });
  const data = await res.json().catch(() => null);
  if (!res.ok) throw Object.assign(new Error(data?.error || `HTTP ${res.status}`), { status: res.status });
  return data;
}

// Each: { id, host, problem, macs: [{ id, label, online }] }.
export const fetchConnected = () => call('GET', '/api/terminal-relays');
export const connectRelay = (address, key) => call('POST', '/api/terminal-relays', { address, key });
export const disconnectRelay = id => call('DELETE', `/api/terminal-relays/${encodeURIComponent(id)}`);
// The Mac's terminals, at the relay it is on. The server has checked both parts.
export const terminalsOn = (host, mac) => `https://${host}/${encodeURIComponent(mac)}/ft/`;

export const listListKeys = () => call('GET', '/api/list-keys');
export const makeListKey = name => call('POST', '/api/list-keys', { name });
export const removeListKey = id => call('DELETE', `/api/list-keys/${encodeURIComponent(id)}`);
