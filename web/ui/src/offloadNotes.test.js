import { describe, expect, it } from 'vitest';
import { busyWith, jobLeader, leadersOf, offloadNotes, settled, standing, whyNot, working } from './offloadNotes.js';

const pair = (state, o = {}) => ({ leader: 'lead', follower: 'fol', removed: null, run: { state, requests: [] }, ...o });
const machines = [{ id: 'lead', label: 'M5' }, { id: 'fol', label: 'Intel​' }];

describe('offloadNotes', () => {
  it('says who offloads to whom, by label, with hidden characters shown', () => {
    expect(offloadNotes([pair('ready')], machines)).toEqual({
      lead: { text: 'Offloads work to Intel⟨U+200B⟩', state: 'ready' },
      fol: { text: 'Runs offloaded work for M5', state: 'ready' },
    });
  });

  it('says a pair is being set up, and leaves out removed and failed ones', () => {
    expect(offloadNotes([pair('checking')], machines).lead.text).toBe('Setting up offloading to Intel⟨U+200B⟩');
    expect(offloadNotes([pair('failed'), pair('ready', { removed: 5 })], machines)).toEqual({});
  });

  it('counts a pair as settled only when it is ready and nothing waits', () => {
    expect(settled(pair('ready'))).toBe(true);
    expect(settled(pair('ready', { removed: 5 }))).toBe(false);
    expect(settled(pair('ready', { run: { state: 'ready', requests: [{ status: 'pending', text: '{}' }] } }))).toBe(false);
    expect(settled(pair('checking'))).toBe(false);
  });

  it("lists every follower a leader sends work to, and the ones it's setting up", () => {
    const ms = [...machines, { id: 'mini', label: 'Mini' }, { id: 'pro', label: 'Pro' }];
    const notes = offloadNotes([pair('ready'), pair('ready', { follower: 'mini' }), pair('planned', { follower: 'pro' })], ms);
    expect(notes.lead).toEqual({ text: 'Offloads work to Intel⟨U+200B⟩, Mini; setting up offloading to Pro', state: 'active' });
    expect(notes.mini.text).toBe('Runs offloaded work for M5');
    expect(offloadNotes([pair('looking', { follower: 'mini' })], ms).lead.text).toBe('Setting up offloading to Mini');
  });
});

describe('whyNot', () => {
  const mac = (id, o = {}) => ({ id, online: true, mode: 'native', ...o });
  const pairs = [pair('ready'), pair('ready', { follower: 'mini' })];

  it('lets a leader lead more Macs and a follower follow more, but not the same two twice, or both roles', () => {
    expect(whyNot('leader', mac('lead'), pairs)).toBe('');
    expect(whyNot('follower', mac('lead'), pairs)).toBe('leads 2 Macs');
    expect(whyNot('leader', mac('fol'), pairs)).toBe('follows lead');
    expect(whyNot('follower', mac('fol'), pairs)).toBe('');
    expect(whyNot('follower', mac('fol'), pairs, x => x, 'new')).toBe('');
    expect(whyNot('follower', mac('fol'), pairs, x => x, 'lead')).toBe('already follows lead');
    expect(whyNot('leader', mac('lead'), pairs, x => x, 'fol')).toBe('already leads fol');
    expect(whyNot('follower', mac('new'), pairs)).toBe('');
  });

  it('refuses offline and container Macs, and a Mac in a run', () => {
    expect(whyNot('leader', mac('x', { online: false }), [])).toBe('offline');
    expect(whyNot('leader', mac('x', { mine: false, may: ['offload'] }), [])).toBe('not yours');
    expect(whyNot('follower', mac('x', { mine: false, may: ['terminal'] }), [])).toBe("its owner hasn't allowed it");
    expect(whyNot('follower', mac('x', { mine: false, may: ['offload'] }), [])).toBe('');
    expect(whyNot('follower', mac('x', { mode: 'container' }), [])).toBe('only runs containers');
    expect(whyNot('leader', mac('lead'), [pair('checking', { run: { kind: 'setup', state: 'checking', requests: [] } })])).toBe('setting up a link');
    expect(whyNot('leader', mac('lead'), [pair('planned', { run: { kind: 'update', state: 'planned', requests: [] } })])).toBe('updating offload');
    expect(whyNot('leader', mac('lead'), [pair('waiting', { run: { kind: 'remove', state: 'waiting', requests: [] } })])).toBe('removing a link');
    expect(whyNot('leader', mac('lead'), [pair('ready', { removed: 5 })])).toBe('');
    expect(whyNot('leader', mac('fol'), [pair('ready', { removed: 5, run: { state: 'waiting', requests: [] } })])).toBe('follows lead');
  });
});

describe('a pair being updated', () => {
  const update = (state, connected = true) => pair(state, { connected, run: { kind: 'update', state, requests: [] } });

  it('still works, during an update and after one that failed', () => {
    for (const state of ['planned', 'setting-up', 'failed', 'cancelled', 'ready']) {
      expect(working(update(state))).toBe(true);
      expect(offloadNotes([update(state)], machines).fol).toEqual({ text: 'Runs offloaded work for M5', state: 'ready' });
    }
    expect(working(update('failed', false))).toBe(false);
    expect(working(pair('failed'))).toBe(false);
    expect(working(pair('ready', { removed: 5 }))).toBe(false);
  });
});

describe('busyWith', () => {
  const run = (kind, state) => ({ kind, state, requests: [] });
  const a = { id: 'a', leader: 'm5', follower: 'big', removed: null, run: run('setup', 'ready') };
  const b = { id: 'b', leader: 'm5', follower: 'intel', removed: null, run: run('update', 'setting-up') };
  it("names another pair's run a Mac is in, but never the pair asked about", () => {
    expect(busyWith('m5', [a, b], a)).toBe('updating offload');
    expect(busyWith('big', [a, b], a)).toBe('');
    expect(busyWith('intel', [a, b], b)).toBe('');
    expect(busyWith('m5', [a, { ...b, run: run('update', 'failed') }], a)).toBe('');
  });
});

describe('a port the leader asked for', () => {
  const p = (state, o = {}) => ({ id: 'a', leader: 'm5', follower: 'big', removed: null, connected: true,
    run: { kind: 'forward', state, requests: [] }, ...o });
  it('leaves the pair working whatever happens to it, and settled once it ends', () => {
    expect([working(p('setting-up')), working(p('failed'))]).toEqual([true, true]);
    expect([settled(p('setting-up')), settled(p('failed')), settled(p('cancelled')), settled(p('ready'))]).toEqual([false, true, true, true]);
    expect(settled(p('failed', { removed: 5 }))).toBe(false);
  });
});

describe('a follower with several leaders', () => {
  const p = (id, leader, o = {}) => ({ id, leader, follower: 'big', removed: null, connected: true,
    run: { kind: 'setup', state: 'ready', requests: [] }, ...o });
  const a = p('a', 'm5');
  const b = p('b', 'intel', { shared: true });
  const macs = jobs => [{ id: 'm5', label: 'M5' }, { id: 'intel', label: 'Intel' }, { id: 'big', label: 'BIG', offload_jobs: jobs }];

  it('names them all, the primary one first, and counts each leader\'s own jobs', () => {
    expect(leadersOf('big', [b, a])).toEqual(['m5', 'intel']);
    expect(offloadNotes([b, a], macs([])).big).toEqual({ text: 'Runs offloaded work for M5, Intel', state: 'ready' });
    const notes = offloadNotes([b, a], macs([{ id: '1', leader: 'intel' }]));
    expect(notes.big).toEqual({ text: 'Running 1 job for Intel', state: 'busy' });
    expect(notes.intel.text).toBe('Offloads work to BIG (1 running)');
    expect(notes.m5.text).toBe('Offloads work to BIG');
    // A job that doesn't say whose it is could be either's.
    expect(offloadNotes([a, b], macs([{ id: '1' }])).big.text).toBe('Running 1 job for M5, Intel');
    expect([jobLeader({}, ['m5']), jobLeader({}, ['m5', 'intel']), jobLeader({ leader: 'intel' }, ['m5'])]).toEqual(['m5', '', 'intel']);
  });

  it('keeps the first leader in the note while a second is set up', () => {
    const adding = { ...b, connected: false, run: { kind: 'setup', state: 'planned', requests: [] } };
    expect(offloadNotes([a, adding], macs([])).big).toEqual({ text: 'Runs offloaded work for M5; setting up offloading from Intel', state: 'active' });
  });

  it('says how each pair stands, and when making one primary is offered', () => {
    expect(standing(a, [a])).toEqual({ rank: '', make: false, none: false });
    expect(standing(a, [a, b])).toEqual({ rank: 'Primary', make: false, none: false });
    expect(standing(b, [a, b])).toEqual({ rank: 'Shared', make: true, none: false });
    expect(standing(b, [{ ...a, removed: 5 }, b])).toEqual({ rank: 'Shared', make: true, none: true });
    expect(standing({ ...b, removed: 5 }, [b]).rank).toBe('');
    // It stopped partway, so the follower may already have changed: the primary one can be put back.
    expect(standing(a, [a, { ...b, run: { kind: 'update', primary: true, state: 'failed', requests: [] } }]).make).toBe(true);
  });
});
