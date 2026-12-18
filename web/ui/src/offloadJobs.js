import { ago, duration } from './format.js';
import { visible } from './visible.js';

// A job a follower runs for its leader, as one line: what it runs, in which repo, and how long it has run of
// its time limit. now is the relay's clock when it read the Mac (the machine's "checked").
export function jobLine(job, now) {
  const ran = Number.isFinite(job.started) && Number.isFinite(now) ? Math.max(0, now - job.started) : null;
  const time = ran == null ? '' : job.timeout ? `${duration(ran)} of ${duration(job.timeout)}` : duration(ran);
  return {
    what: job.agent ? 'Claude agent' : visible(job.command || '?'),
    agent: !!job.agent,
    repo: visible(job.repo || ''),
    time,
  };
}

export const jobCount = n => `${n} job${n === 1 ? '' : 's'}`;

const STATES = { passed: 'Passed', failed: 'Failed', 'timed-out': 'Timed out', cancelled: 'Cancelled', refused: 'Refused', unknown: 'Unknown' };

// A job that ended, as one line: how it ended (and its exit code if it failed), what, where, when and how long.
export function historyLine(job, now = Date.now() / 1000) {
  const ran = Number.isFinite(job.started) && Number.isFinite(job.ended) && job.ended >= job.started ? duration(job.ended - job.started) : '';
  const state = STATES[job.state] || 'Unknown';
  return {
    state: job.state === 'failed' && Number.isInteger(job.exit) ? `${state} (exit ${job.exit})` : state,
    tone: job.state === 'passed' ? 'ok' : job.state === 'failed' || job.state === 'timed-out' ? 'danger' : 'muted',
    what: job.agent ? 'Claude agent' : visible(job.command || '?'),
    agent: !!job.agent,
    repo: visible(job.repo || ''),
    when: Number.isFinite(job.ended) ? ago(job.ended, now) : '',
    ran,
    note: visible((job.note || '').replace(/\s+/g, ' ').trim()),
  };
}

// This Mac's place in offload: the Macs it sends work to, or the one it runs work for.
export function offloadRole(id, pairs, label = x => x) {
  const live = pairs.filter(p => !p.removed);
  const followers = live.filter(p => p.leader === id).map(p => label(p.follower));
  const leader = live.find(p => p.follower === id);
  if (followers.length) return `Leader: sends jobs to ${followers.join(', ')}`;
  if (leader) return `Follower: runs jobs for ${label(leader.leader)}`;
  return 'Not in an offload pair';
}
