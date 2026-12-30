// Sign-in and people: calls to the relay's /api/auth and /api/people, and the passkey ceremonies.

async function call(method, path, body, signal) {
  const headers = { 'X-Fleet-Request': '1' };
  if (body !== undefined) headers['Content-Type'] = 'application/json';
  const res = await fetch(path, {
    method,
    headers: method === 'GET' ? {} : headers,
    body: body === undefined ? undefined : typeof body === 'string' ? body : JSON.stringify(body),
    cache: 'no-store',
    signal,
  });
  const text = await res.text();
  let data = null;
  try {
    data = text ? JSON.parse(text) : null;
  } catch {}
  if (!res.ok) throw Object.assign(new Error(data?.error || `HTTP ${res.status}`), { status: res.status });
  return data;
}

// { setup, github, google, passkeys, email, passwords, person }: person is null when signed out; email says
// whether the relay can send sign-in links.
export const authState = () => call('GET', '/api/auth/state');
export const claimSetup = (code, name) => call('POST', '/api/auth/setup', { code, name });
export const acceptInvite = (token, name) => call('POST', '/api/auth/invite', { token, name });
export const signOut = () => call('POST', '/api/auth/logout');

// Sign-in links: the relay mails one to a confirmed address; the page the link opens finishes it.
export const emailLink = email => call('POST', '/api/auth/email/start', { email });
export const useEmailLink = token => call('POST', '/api/auth/email/finish', { token });
export const passwordSignIn = (email, password) => call('POST', '/api/auth/password', { email, password });

// Your own ways in.
export const setEmail = email => call('PUT', '/api/me/email', { email });
export const removeEmail = () => call('DELETE', '/api/me/email');
export const setPassword = (current, password) => call('PUT', '/api/me/password', { current, password });
export const removePassword = () => call('DELETE', '/api/me/password');
export const unlink = what => call('DELETE', `/api/me/signins/${encodeURIComponent(what)}`);

export const listPeople = () => call('GET', '/api/people');
export const invite = role => call('POST', '/api/people/invites', { role });
export const listInvites = () => call('GET', '/api/people/invites');
export const setInviteRole = (id, role) => call('PATCH', `/api/people/invites/${encodeURIComponent(id)}`, { role });
export const cancelInvite = id => call('DELETE', `/api/people/invites/${encodeURIComponent(id)}`);
export const setRole = (id, role) => call('PATCH', `/api/people/${encodeURIComponent(id)}`, { role });
export const removePerson = id => call('DELETE', `/api/people/${encodeURIComponent(id)}`);

export const listKeys = () => call('GET', '/api/me/keys');
export const addKey = (name, key) => call('POST', '/api/me/keys', { name, key });
export const removeKey = id => call('DELETE', `/api/me/keys/${encodeURIComponent(id)}`);

export function b64urlToBytes(s) {
  const b = atob(s.replace(/-/g, '+').replace(/_/g, '/') + '='.repeat((4 - (s.length % 4)) % 4));
  return Uint8Array.from(b, c => c.charCodeAt(0));
}

export function bytesToB64url(buf) {
  const bytes = new Uint8Array(buf);
  let s = '';
  for (const b of bytes) s += String.fromCharCode(b);
  return btoa(s).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

// The relay's options as the browser API takes them, where the browser can't parse the JSON form itself.
export function creationOptions(pk) {
  if (globalThis.PublicKeyCredential?.parseCreationOptionsFromJSON) return PublicKeyCredential.parseCreationOptionsFromJSON(pk);
  return {
    ...pk,
    challenge: b64urlToBytes(pk.challenge),
    user: { ...pk.user, id: b64urlToBytes(pk.user.id) },
    excludeCredentials: (pk.excludeCredentials || []).map(c => ({ ...c, id: b64urlToBytes(c.id) })),
  };
}

export function requestOptions(pk) {
  if (globalThis.PublicKeyCredential?.parseRequestOptionsFromJSON) return PublicKeyCredential.parseRequestOptionsFromJSON(pk);
  return {
    ...pk,
    challenge: b64urlToBytes(pk.challenge),
    allowCredentials: (pk.allowCredentials || []).map(c => ({ ...c, id: b64urlToBytes(c.id) })),
  };
}

// A credential as JSON for the relay.
export function credentialJSON(c) {
  if (typeof c.toJSON === 'function') return c.toJSON();
  const r = c.response;
  const response = { clientDataJSON: bytesToB64url(r.clientDataJSON) };
  if (r.attestationObject) {
    response.attestationObject = bytesToB64url(r.attestationObject);
    if (r.getTransports) response.transports = r.getTransports();
  } else {
    response.authenticatorData = bytesToB64url(r.authenticatorData);
    response.signature = bytesToB64url(r.signature);
    if (r.userHandle) response.userHandle = bytesToB64url(r.userHandle);
  }
  return { id: c.id, rawId: bytesToB64url(c.rawId), type: c.type, response, clientExtensionResults: c.getClientExtensionResults?.() || {} };
}

// Adds a passkey for whoever is signed in.
export async function addPasskey() {
  const opts = await call('POST', '/api/auth/passkey/register/begin');
  const cred = await navigator.credentials.create({ publicKey: creationOptions(opts.publicKey) });
  return call('POST', '/api/auth/passkey/register/finish', JSON.stringify(credentialJSON(cred)));
}

// Whether this browser has signed in with a passkey before, so the sign-in page can ask for it unprompted.
// Only a hint: storage can be blocked, and the passkey can be gone.
const PASSKEY_USED = 'fleet-passkey-used';
export function passkeyUsed() {
  try {
    return localStorage.getItem(PASSKEY_USED) === '1';
  } catch {
    return false;
  }
}
function rememberPasskey(used) {
  try {
    if (used) localStorage.setItem(PASSKEY_USED, '1');
    else localStorage.removeItem(PASSKEY_USED);
  } catch {}
}

// Signs in with a passkey: the browser offers the ones it has for this relay. The signal gives up on it, prompt
// included.
export async function passkeySignIn(signal) {
  const opts = await call('POST', '/api/auth/passkey/login/begin', undefined, signal);
  const cred = await navigator.credentials.get({ publicKey: requestOptions(opts.publicKey), signal });
  try {
    const person = await call('POST', '/api/auth/passkey/login/finish', JSON.stringify(credentialJSON(cred)), signal);
    rememberPasskey(true);
    return person;
  } catch (e) {
    if (e.status === 401) rememberPasskey(false); // the relay no longer knows it: don't keep asking for it
    throw e;
  }
}

// Where to go after signing in: a same-site path from ?next=, else the dashboard.
export function nextPath(search = window.location.search) {
  const n = new URLSearchParams(search).get('next') || '/';
  return n.startsWith('/') && !n.startsWith('//') && !n.startsWith('/\\') ? n : '/';
}
