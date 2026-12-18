import { visible } from './visible.js';
import { jobCount } from './offloadJobs.js';

const ACTIVE = ['waiting', 'looking', 'planned', 'setting-up', 'checking'];

// A pair is settled once it's set up and nothing waits for an admin: the dashboard then shows it as one line.
// A port the leader asked for that wasn't opened leaves the pair as it was: still set up, and shown as such.
const askEnded = run => run.kind === 'forward' && ['failed', 'cancelled'].includes(run.state);
export function settled(pair) {
  return (pair.run.state === 'ready' || askEnded(pair.run)) && !pair.removed
    && !pair.run.requests.some(r => r.status === 'pending' && r.text != null);
}

// A pair that's set up: its setup finished, or an offload update runs on it. An update keeps the pair's access
// whatever happens to it, so the pair works throughout, and after one that failed.
export function working(pair) {
  return !pair.removed && (pair.run.state === 'ready' || (['update', 'forward'].includes(pair.run.kind) && pair.connected));
}

// One short line per Mac in a pair, for the machine table: who it offloads to, or from. A leader may have
// several followers. Removed pairs, and ones that stopped before they were set up, aren't mentioned.
export function offloadNotes(pairs, machines) {
  const label = id => visible(machines.find(m => m.id === id)?.label || id);
  const running = id => (machines.find(m => m.id === id)?.offload_jobs || []).length;
  const notes = {};
  const leads = {};
  for (const p of pairs) {
    if (p.removed) continue;
    const { leader: l, follower: f } = p;
    if (working(p)) {
      const n = running(f);
      (leads[l] ??= { ready: [], active: [] }).ready.push(n ? `${label(f)} (${n} running)` : label(f));
      notes[f] = n ? { text: `Running ${jobCount(n)} for ${label(l)}`, state: 'busy' }
        : { text: `Runs offloaded work for ${label(l)}`, state: 'ready' };
    } else if (ACTIVE.includes(p.run.state)) {
      (leads[l] ??= { ready: [], active: [] }).active.push(label(f));
      notes[f] = { text: `Setting up offloading from ${label(l)}`, state: 'active' };
    }
  }
  for (const [l, { ready, active }] of Object.entries(leads)) {
    const parts = [];
    if (ready.length) parts.push(`Offloads work to ${ready.join(', ')}`);
    if (active.length) parts.push(`${ready.length ? 'setting' : 'Setting'} up offloading to ${active.join(', ')}`);
    notes[l] = { text: parts.join('; '), state: active.length ? 'active' : 'ready' };
  }
  return notes;
}

// Pairs that still count: not removed, or removed and still being cleaned up.
const live = p => !p.removed || ACTIVE.includes(p.run.state);

// Why a Mac can't take a role in a new pair, or '' if it can. The relay's rules: a Mac may lead any number
// of followers, follows at most one leader, never both leads and follows, and is in one run at a time.
// What a Mac is busy with in another pair, or '': a Mac is in one run at a time, so while one runs, it can't
// join a new pair, and no other pair it's in can be updated. except is the pair being asked about.
const DOING = { setup: 'setting up a pair', update: 'updating offload', remove: 'removing a pair' };
export function busyWith(id, pairs, except = null) {
  const p = pairs.find(q => q !== except && (!except || q.id !== except.id) && ACTIVE.includes(q.run.state)
    && [q.leader, q.follower].includes(id));
  return p ? DOING[p.run.kind] || 'in another run' : '';
}

export function whyNot(role, m, pairs, labelOf = id => id) {
  if (m.mode === 'container') return 'only runs containers';
  if (!m.online) return 'offline';
  const boss = pairs.find(p => live(p) && p.follower === m.id);
  if (boss) return `follows ${labelOf(boss.leader)}`;
  if (role === 'follower') {
    const n = pairs.filter(p => live(p) && p.leader === m.id).length;
    if (n) return `leads ${n} Mac${n === 1 ? '' : 's'}`;
  }
  return busyWith(m.id, pairs);
}
