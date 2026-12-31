// Calls from the dashboard to the relay. Session kill reuses fleet-web's WebSocket action, as term.js does.

export async function fetchMachines() {
  const res = await fetch('/api/machines', { cache: 'no-store' });
  if (!res.ok) throw new Error(`machines: HTTP ${res.status}`);
  return res.json();
}

// A Mac's offload jobs: running, and ended in the last 7 days. available is false when it can't say.
export async function fetchJobs(machine) {
  const res = await fetch(`/api/machines/${encodeURIComponent(machine)}/jobs`, { cache: 'no-store' });
  if (!res.ok) throw new Error(`jobs: HTTP ${res.status}`);
  return res.json();
}

export async function fetchMe() {
  const res = await fetch('/api/me');
  return res.ok ? (await res.json()).user || '' : '';
}

export function wsUrl(machine, path, loc = window.location) {
  return `${loc.protocol === 'https:' ? 'wss' : 'ws'}://${loc.host}/${machine}/${path}`;
}

export function killSession(machine, sessionId) {
  return new Promise(resolve => {
    const ws = new WebSocket(`${wsUrl(machine, 'ws')}?session=${encodeURIComponent(sessionId)}&action=kill`);
    const done = () => resolve();
    ws.addEventListener('close', done);
    ws.addEventListener('error', done);
    setTimeout(done, 4000);
  });
}

export async function getDisplay(machine) {
  const res = await fetch(`/${encodeURIComponent(machine)}/display`, { cache: 'no-store' });
  if (!res.ok) throw new Error(`display: HTTP ${res.status}`);
  return res.json();
}

// keepalive lets the restore go out while the page is closing.
export async function setDisplay(machine, mode, { keepalive = false } = {}) {
  const res = await fetch(`/${encodeURIComponent(machine)}/display`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', 'X-Fleet-Request': '1' },
    body: JSON.stringify({ mode }),
    keepalive,
  });
  const body = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(body.error || `HTTP ${res.status}`);
  return body;
}

export async function endScreen(machine, id) {
  const res = await fetch(`/api/machines/${encodeURIComponent(machine)}/screens/${Number(id)}/end`, {
    method: 'POST',
    headers: { 'X-Fleet-Request': '1' },
  });
  if (!res.ok) throw new Error((await res.json().catch(() => ({}))).error || `HTTP ${res.status}`);
}

// ---- joining the fleet ----

async function adminPost(path, body) {
  const res = await fetch(path, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', 'X-Fleet-Request': '1' },
    body: JSON.stringify(body ?? {}),
  });
  const out = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(out.error || `HTTP ${res.status}`);
  return out;
}

export async function fetchEnrollments() {
  const res = await fetch('/api/enrollments', { cache: 'no-store' });
  return res.ok ? res.json() : [];
}

// On a relay for Fleet Terminal only: the waiting Mac that shows a code.
export const findEnrollment = code => adminPost('/api/enrollments/find', { code });
export const approveEnrollment = (request, form) => adminPost(`/api/enrollments/${encodeURIComponent(request)}/approve`, form);
export const rejectEnrollment = request => adminPost(`/api/enrollments/${encodeURIComponent(request)}/reject`);
export const revokeMachine = id => adminPost(`/api/machines/${encodeURIComponent(id)}/revoke`);
export const requestUpdate = id => adminPost(`/api/machines/${encodeURIComponent(id)}/update`);
// Whether the relay asks this Mac to install each new Fleet release, with nobody asking.
export const autoUpdateFleet = (id, on) => adminPost(`/api/machines/${encodeURIComponent(id)}/auto-update`, { on });

// Who may use a Mac, for its owner. may is null for someone with no setting of their own: they have everyone's.
const accessPath = id => `/api/machines/${encodeURIComponent(id)}/access`;
// When a Mac starts offload jobs, set by its owner (offloadLimits.js).
const limitsPath = id => `/api/machines/${encodeURIComponent(id)}/limits`;
export const limitsApi = {
  get: id => offloadGet(limitsPath(id)),
  set: (id, limits) => ownerPut(limitsPath(id), limits),
};

async function ownerPut(path, body) {
  const res = await fetch(path, { method: 'PUT', headers: { 'Content-Type': 'application/json', 'X-Fleet-Request': '1' },
    body: JSON.stringify(body) });
  const out = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(out.error || `HTTP ${res.status}`);
  return out;
}

export const accessApi = {
  get: id => offloadGet(accessPath(id)),
  set: (id, access) => ownerPut(accessPath(id), access),
  give: (id, to) => adminPost(`/api/machines/${encodeURIComponent(id)}/owner`, { to }),
};

// ---- saved screen sign-ins (ciphertext only; see vault.js) ----

async function vaultCall(method, path, body) {
  const opts = { method, cache: 'no-store', headers: {} };
  if (method !== 'GET') opts.headers['X-Fleet-Request'] = '1';
  if (body !== undefined) {
    opts.headers['Content-Type'] = 'application/json';
    opts.body = JSON.stringify(body);
  }
  const res = await fetch(`/api/vault${path}`, opts);
  if (res.status === 404 && method === 'GET' && path) return null;
  if (!res.ok) throw new Error((await res.json().catch(() => ({}))).error || `HTTP ${res.status}`);
  return res.status === 204 ? null : res.json();
}

export const vaultApi = {
  state: () => vaultCall('GET', ''),
  registerPasskey: id => vaultCall('PUT', '/passkey', { id }),
  get: machine => vaultCall('GET', `/${encodeURIComponent(machine)}`),
  put: (machine, blob) => vaultCall('PUT', `/${encodeURIComponent(machine)}`, blob),
  forget: machine => vaultCall('DELETE', `/${encodeURIComponent(machine)}`),
};

// ---- offload pairs (the rules are in web/offload_setup.py) ----

async function offloadGet(path) {
  const res = await fetch(path, { cache: 'no-store' });
  const out = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(out.error || `HTTP ${res.status}`);
  return out;
}

const pairPath = (id, action) => `/api/offload/pairs/${encodeURIComponent(id)}/${action}`;

// Every decision carries the digest of what the admin saw, so an older page can't approve newer content.
export const offloadApi = {
  pairs: async () => (await offloadGet('/api/offload')).pairs || [],
  audit: async () => (await offloadGet('/api/offload/audit')).entries || [],
  create: form => adminPost('/api/offload/pairs', form),
  cancel: id => adminPost(pairPath(id, 'cancel')),
  // The Claude accounts signed in on a Mac, for its owner only: [{ id, email, plan }]. id '' is its usual one.
  accounts: async machine => (await offloadGet(`/api/machines/${encodeURIComponent(machine)}/claude-accounts`)).accounts || [],
  // review: 'none' sets up without Claude's review; an account's id has that one review it.
  retry: (id, installClaude, review = '') => adminPost(pairPath(id, 'retry'), { install_claude: installClaude, ...(review && { review }) }),
  remove: id => adminPost(pairPath(id, 'remove')),
  // Forgets a removed pair, so it's no longer listed.
  delete: id => adminPost(pairPath(id, 'delete')),
  // forwards: the follower's ports the pair's key may listen on from now on; left out, the pair keeps its own.
  update: (id, forwards) => adminPost(pairPath(id, 'update'), forwards === undefined ? undefined : { forwards }),
  // Makes this pair's leader the follower's primary one, with an update both Macs' plans are approved for.
  primary: id => adminPost(pairPath(id, 'primary')),
  // Whether the leader may open a port itself, with no one approving it; only: the ports it may (empty: any).
  forwarding: (id, on, only) => adminPost(pairPath(id, 'forwarding'), { on, only }),
  // Whether Fleet updates offload by itself on this pair's leader, and so on all its pairs.
  autoUpdate: (id, on) => adminPost(pairPath(id, 'auto-update'), { on }),
  decidePlan: (id, run, machine, digest, approve) => adminPost(pairPath(id, 'plan'), { run, machine, digest, approve }),
  decide: (id, run, request, digest, approve) => adminPost(pairPath(id, 'decide'), { run, request, digest, approve }),
};
