import { describe, expect, it } from 'vitest';
import { historyLine, jobCount, jobLine, offloadRole } from './offloadJobs.js';
import { offloadNotes } from './offloadNotes.js';

const job = (o = {}) => ({ id: 'aaaaaaaaaaaa', repo: 'projects/app', command: 'npm test', agent: false, started: 1000, timeout: 1800, ...o });

describe('jobLine', () => {
  it('says what runs, where, and how long of its limit', () => {
    expect(jobLine(job(), 1000 + 4 * 60 + 5)).toEqual({ what: 'npm test', agent: false, repo: 'projects/app', time: '4m of 30m' });
    expect(jobLine(job({ agent: true, command: '' }), 1000 + 3700).what).toBe('Claude agent');
    expect(jobLine(job({ timeout: null }), 1030).time).toBe('30s');
    expect(jobLine(job({ started: null }), 1030).time).toBe('');
    expect(jobLine(job({ command: 'echo \u202e<b>' }), 1000).what).toBe('echo ⟨U+202E⟩<b>');
  });

  it('counts jobs', () => {
    expect([jobCount(1), jobCount(2)]).toEqual(['1 job', '2 jobs']);
  });
});

describe('offload notes with running jobs', () => {
  const pair = (follower = 'fol') => ({ leader: 'lead', follower, removed: null, run: { state: 'ready', requests: [] } });
  it("says a follower is busy, and how many run on each of its leader's followers", () => {
    const machines = [{ id: 'lead', label: 'M5' }, { id: 'fol', label: 'BIG', offload_jobs: [job(), job({ id: 'b'.repeat(12) })] },
      { id: 'mini', label: 'Intel', offload_jobs: [] }];
    const notes = offloadNotes([pair(), pair('mini')], machines);
    expect(notes.fol).toEqual({ text: 'Running 2 jobs for M5', state: 'busy' });
    expect(notes.mini).toEqual({ text: 'Runs offloaded work for M5', state: 'ready' });
    expect(notes.lead.text).toBe('Offloads work to BIG (2 running), Intel');
  });
});

describe('historyLine', () => {
  const ended = (o = {}) => job({ state: 'passed', exit: 0, ended: 1300, note: '', ...o });
  it('says how a job ended, what, where, when and for how long', () => {
    expect(historyLine(ended(), 1300 + 3600)).toEqual({ state: 'Passed', tone: 'ok', what: 'npm test', agent: false,
      repo: 'projects/app', when: '1h 0m ago', ran: '5m', note: '' });
    const failed = historyLine(ended({ state: 'failed', exit: 2, note: 'two\n  tests failed' }), 1400);
    expect([failed.state, failed.tone, failed.note]).toEqual(['Failed (exit 2)', 'danger', 'two tests failed']);
    expect(historyLine(ended({ state: 'timed-out', exit: 124 }), 1400).state).toBe('Timed out');
    expect(historyLine(ended({ state: 'refused', exit: 75, started: null }), 1400)).toMatchObject({ state: 'Refused', tone: 'muted', ran: '' });
    expect(historyLine(ended({ state: 'odd' }), 1400).state).toBe('Unknown');
    expect(historyLine(ended({ agent: true }), 1400).what).toBe('Claude agent');
  });
});

describe('offloadRole', () => {
  const pairs = [{ leader: 'm5', follower: 'big', removed: null }, { leader: 'm5', follower: 'intel', removed: null },
    { leader: 'm5', follower: 'old', removed: 5 }];
  it("says a Mac's place in offload", () => {
    expect(offloadRole('m5', pairs)).toBe('Leader: sends jobs to big, intel');
    expect(offloadRole('big', pairs)).toBe('Follower: runs jobs for m5');
    expect(offloadRole('old', pairs)).toBe('Not linked for offloading');
    const second = { leader: 'mini', follower: 'big', removed: null, shared: true };
    expect(offloadRole('big', [second, ...pairs])).toBe('Follower: runs jobs for m5 (primary), mini (shared)');
    expect(offloadRole('big', [second])).toBe('Follower: runs jobs for mini (shared). No leader is primary');
  });
});
