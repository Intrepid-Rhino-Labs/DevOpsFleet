// What a machine row says about its Fleet version, and whether it offers an update.

const parse = v => (typeof v === 'string' && /^\d{1,6}\.\d{1,6}\.\d{1,6}$/.test(v) ? v.split('.').map(Number) : null);

// newer(a, b): a is a later version than b. False if either isn't like 1.2.3.
export function newer(a, b) {
  const x = parse(a), y = parse(b);
  if (!x || !y) return false;
  for (let i = 0; i < 3; i++) if (x[i] !== y[i]) return x[i] > y[i];
  return false;
}

const plural = (n, word) => `${n} ${word}${n === 1 ? '' : 's'}`;

// What an installed update waits on, in words.
function waitingOn(m) {
  const n = (m.sessions || []).length;
  const words = {
    sessions: `its ${plural(n, 'terminal session')} end${n === 1 ? 's' : ''}`,
    leases: 'its slot leases end',
    setup: 'offload setup here ends',
  };
  return (m.update_blocked_by || []).map(b => words[b]).filter(Boolean).join(' and ');
}

// { text, tone: 'muted' | 'warn' | 'danger', offer, endSessions } or null. offer is the version an Update
// button installs. endSessions, when set, is how many terminal sessions stand alone between an installed
// update and its start: ending them lets the agent restart.
export function updateLine(m) {
  // The relay leaves the version out for someone who may not use the Mac. A null one is an old agent's.
  if (m.may && m.version === undefined) return null;
  if (!m.version) {
    // Agents before 0.2.9 don't report a version, and can't be updated from here.
    return m.online ? { text: 'Fleet 0.2.8 or older: update it on the Mac', tone: 'muted', offer: null } : null;
  }
  const base = `Fleet ${m.version}`;
  const behind = m.online && newer(m.latest, m.version) ? m.latest : null;
  if (m.update_installed && m.update_installed !== m.version) {
    const why = waitingOn(m);
    const n = (m.sessions || []).length;
    const onlySessions = (m.update_blocked_by || []).join() === 'sessions' && n > 0;
    return {
      text: `Fleet ${m.update_installed} installed · ${why ? `still running ${m.version} until ${why}` : 'restarting…'}`,
      tone: 'warn', offer: null, endSessions: m.online && onlySessions ? n : 0,
    };
  }
  // An agent before 0.2.11 says only this, such as "Fleet 0.2.10 starts once its terminal sessions end".
  if (m.update_waiting) return { text: `${base} · ${m.update_waiting}`, tone: 'warn', offer: null };
  const req = m.update_request;
  // The relay asks by itself for a Mac set to install each release (its name for that is fixed in updates.go).
  const itself = req?.by === 'relay (auto update)' ? ' by itself' : '';
  if (req && !req.result) return { text: `${base} · updating to ${req.version}${itself}…`, tone: 'warn', offer: null };
  if (req && req.result && !req.result.ok) {
    return { text: `${base} · update to ${req.version}${itself} failed: ${req.result.message}`, tone: 'danger', offer: behind };
  }
  if (req && req.result?.ok) return { text: `${base} · ${req.version} installed, starting…`, tone: 'warn', offer: null };
  return { text: base, tone: 'muted', offer: behind };
}
