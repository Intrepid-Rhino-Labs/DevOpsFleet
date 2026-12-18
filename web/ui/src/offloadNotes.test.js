import { describe, expect, it } from 'vitest';
import { busyWith, offloadNotes, settled, whyNot, working } from './offloadNotes.js';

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

  it('lets a leader lead more Macs, and keeps a follower to one leader', () => {
    expect(whyNot('leader', mac('lead'), pairs)).toBe('');
    expect(whyNot('follower', mac('lead'), pairs)).toBe('leads 2 Macs');
    expect(whyNot('leader', mac('fol'), pairs)).toBe('follows lead');
    expect(whyNot('follower', mac('fol'), pairs)).toBe('follows lead');
    expect(whyNot('follower', mac('new'), pairs)).toBe('');
  });

  it('refuses offline and container Macs, and a Mac in a run', () => {
    expect(whyNot('leader', mac('x', { online: false }), [])).toBe('offline');
    expect(whyNot('follower', mac('x', { mode: 'container' }), [])).toBe('only runs containers');
    expect(whyNot('leader', mac('lead'), [pair('checking', { run: { kind: 'setup', state: 'checking', requests: [] } })])).toBe('setting up a pair');
    expect(whyNot('leader', mac('lead'), [pair('planned', { run: { kind: 'update', state: 'planned', requests: [] } })])).toBe('updating offload');
    expect(whyNot('leader', mac('lead'), [pair('waiting', { run: { kind: 'remove', state: 'waiting', requests: [] } })])).toBe('removing a pair');
    expect(whyNot('leader', mac('lead'), [pair('ready', { removed: 5 })])).toBe('');
    expect(whyNot('follower', mac('fol'), [pair('ready', { removed: 5, run: { state: 'waiting', requests: [] } })])).toBe('follows lead');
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
