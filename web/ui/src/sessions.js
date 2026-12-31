// The sessions open in a Mac's Fleet Terminal, as the Mac says them: { id, name, place, state }. A Mac is not to be
// trusted with more than text, so anything else is dropped. null: it can't say, as Fleet Terminal there is older.
const STATES = { needs: 'Needs you', failed: 'Failed', finished: 'Finished', working: 'Working', idle: 'Idle' };
const text = (v, most) => (typeof v === 'string' ? v.slice(0, most) : '');

export function readSessions(body) {
  if (!Array.isArray(body?.sessions)) return null;
  return body.sessions.slice(0, 200).filter(s => typeof s?.id === 'string' && /^[\w-]{1,64}$/.test(s.id)).map(s => ({
    id: s.id, name: text(s.name, 120) || 'Terminal', place: text(s.place, 120), state: Object.hasOwn(STATES, s.state) ? s.state : '',
  }));
}
export const stateName = s => STATES[s] || '';

export async function fetchSessions(mac) {
  const res = await fetch(`/${encodeURIComponent(mac)}/ft/api/sessions`, { cache: 'no-store', signal: AbortSignal.timeout(8000) });
  if (res.status === 404) return null;
  if (!res.ok) throw new Error(`sessions: HTTP ${res.status}`);
  return readSessions(await res.json());
}

// Fleet Terminal's page on the Mac, at one of its sessions, or with a new one.
export const terminalsAt = mac => `/${encodeURIComponent(mac)}/ft/`;
export const sessionAt = (mac, id) => `${terminalsAt(mac)}#tab=${encodeURIComponent(id)}`;
export const newSessionAt = mac => `${terminalsAt(mac)}#new`;
