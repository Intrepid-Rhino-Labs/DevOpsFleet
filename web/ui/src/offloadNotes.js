import { visible } from './visible.js';
import { jobCount } from './offloadJobs.js';
import { may } from './rights.js';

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

// The leaders a Mac runs jobs for, its primary one first.
export const leadersOf = (id, pairs) => pairs.filter(p => working(p) && p.follower === id)
  .sort((a, b) => !!a.shared - !!b.shared).map(p => p.leader);

// Which leader sent a job: the job says, or it's a follower's only leader. '' if that isn't known.
export const jobLeader = (job, leaders) => job.leader || (leaders.length === 1 ? leaders[0] : '');

// One short line per Mac in a pair, for the machine table: who it offloads to, or from. A leader may have
// several followers, and a follower several leaders. Removed pairs, and ones that stopped before they were set up, aren't mentioned.
export function offloadNotes(pairs, machines) {
  const label = id => visible(machines.find(m => m.id === id)?.label || id);
  const jobs = id => machines.find(m => m.id === id)?.offload_jobs || [];
  const notes = {};
  const leads = {};
  const follows = {};
  for (const p of pairs) {
    if (p.removed) continue;
    const { leader: l, follower: f } = p;
    if (working(p)) {
      const leaders = leadersOf(f, pairs);
      const n = jobs(f).filter(j => jobLeader(j, leaders) === l).length;
      (leads[l] ??= { ready: [], active: [] }).ready.push(n ? `${label(f)} (${n} running)` : label(f));
      follows[f] ??= [];
    } else if (ACTIVE.includes(p.run.state)) {
      (leads[l] ??= { ready: [], active: [] }).active.push(label(f));
      (follows[f] ??= []).push(label(l));
    }
  }
  for (const [f, setting] of Object.entries(follows)) {
    const leaders = leadersOf(f, pairs);
    const n = jobs(f).length;
    const parts = [];
    if (leaders.length) {
      // With jobs running, the leaders they're for, if every job says.
      const from = [...new Set(jobs(f).map(j => jobLeader(j, leaders)))];
      const names = (n && from.every(Boolean) ? from : leaders).map(label).join(', ');
      parts.push(n ? `Running ${jobCount(n)} for ${names}` : `Runs offloaded work for ${names}`);
    }
    if (setting.length) parts.push(`${leaders.length ? 'setting' : 'Setting'} up offloading from ${setting.join(', ')}`);
    notes[f] = { text: parts.join('; '), state: setting.length ? 'active' : n ? 'busy' : 'ready' };
  }
  for (const [l, { ready, active }] of Object.entries(leads)) {
    const parts = [];
    if (ready.length) parts.push(`Offloads work to ${ready.join(', ')}`);
    if (active.length) parts.push(`${ready.length ? 'setting' : 'Setting'} up offloading to ${active.join(', ')}`);
    notes[l] = { text: parts.join('; '), state: active.length ? 'active' : 'ready' };
  }
  return notes;
}

// How a pair stands among its follower's leaders. rank: '' while its leader is the only one, and primary. make:
// "Make primary" is offered: on a shared pair, and on the primary one after making another primary stopped partway,
// since the follower may already have changed. none: the follower has no primary leader.
export function standing(pair, pairs) {
  if (pair.removed) return { rank: '', make: false, none: false };
  const others = pairs.filter(q => q.id !== pair.id && !q.removed && q.follower === pair.follower);
  const stopped = others.some(q => q.run.primary && ['failed', 'cancelled'].includes(q.run.state));
  return {
    rank: pair.shared ? 'Shared' : others.length ? 'Primary' : '',
    make: !!pair.shared || stopped,
    none: !!pair.shared && others.every(q => q.shared),
  };
}

// Pairs that still count: not removed, or removed and still being cleaned up.
const live = p => !p.removed || ACTIVE.includes(p.run.state);

// What a Mac is busy with in another pair, or '': a Mac is in one run at a time, so while one runs, it can't
// join a new pair, and no other pair it's in can be updated. except is the pair being asked about.
const DOING = { setup: 'setting up a link', update: 'updating offload', remove: 'removing a link' };
export function busyWith(id, pairs, except = null) {
  const p = pairs.find(q => q !== except && (!except || q.id !== except.id) && ACTIVE.includes(q.run.state)
    && [q.leader, q.follower].includes(id));
  return p ? DOING[p.run.kind] || 'in another run' : '';
}

// Why a Mac can't take a role in a new pair, or '' if it can. The relay's rules: a Mac may lead any number of
// followers or follow any number of leaders, never both, two Macs are in one pair at most, and a Mac is in one
// run at a time. The leader is the person's own, and the follower's owner lets them offload to it. other is the Mac chosen for the other role, if one is.
export function whyNot(role, m, pairs, labelOf = id => id, other = '') {
  if (m.mode === 'container') return 'only runs containers';
  if (m.mode === 'terminals') return 'only shares its terminals';
  if (!m.online) return 'offline';
  if (role === 'leader' && m.mine === false) return 'not yours';
  if (role === 'follower' && !may(m, 'offload')) return 'its owner hasn\'t allowed it';
  const bosses = pairs.filter(p => live(p) && p.follower === m.id).map(p => p.leader);
  const followers = pairs.filter(p => live(p) && p.leader === m.id).map(p => p.follower);
  if (role === 'leader') {
    if (bosses.length) return `follows ${bosses.map(labelOf).join(', ')}`;
    if (followers.includes(other)) return `already leads ${labelOf(other)}`;
  } else {
    if (followers.length) return `leads ${followers.length} Mac${followers.length === 1 ? '' : 's'}`;
    if (bosses.includes(other)) return `already follows ${labelOf(other)}`;
  }
  return busyWith(m.id, pairs);
}
