import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { flushPromises, mount } from '@vue/test-utils';
import OffloadApproval from './OffloadApproval.vue';
import OffloadPairs from './OffloadPairs.vue';
import OffloadPlan from './OffloadPlan.vue';
import OffloadSetup from './OffloadSetup.vue';
import ReviewChoice from './ReviewChoice.vue';

const KEY = 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI' + 'A'.repeat(43);
const PLAN = JSON.stringify({
  steps: [
    { step: 'install_entry', input: { path: '~/offload/entry.py', sha256: 'ab'.repeat(32) }, why: 'The only command.' },
    { step: 'allow_pair_key', input: { path: '~/.ssh/authorized_keys', line: 'restrict <key>' }, why: 'Lets the key in.', asks_again: true },
    { step: 'offload', input: { command: 'offload setup' }, why: 'Tools.', after_both_macs_are_set_up: true },
  ],
  claude_says: '<img src=x onerror=alert(1)> Node is there.‮',
});
const NOW = 1000;
const request = (o = {}) => ({ id: 'r1', machine: 'follow', kind: 'action', digest: 'd'.repeat(64), status: 'pending', sent: 900,
  expires: NOW + 125, text: JSON.stringify({ tool: 'fleet:allow_pair_key', input: { line: 'restrict ' + KEY }, cwd: '/Users/me', reason: 'Lets the key in.' }), ...o });
const pair = (state = 'planned', o = {}) => ({
  id: '0123456789abcdef', leader: 'lead', follower: 'follow', folders: ['projects'], docker: false, by: 'admin', created: 1,
  removed: null, connected: false,
  run: { id: 'fedcba9876543210', kind: 'setup', state, why: '', macs: {
    follow: { role: 'follower', done: null, note: '', joined: true, plan: { text: PLAN, digest: 'p'.repeat(64), status: 'pending' } },
    lead: { role: 'leader', done: null, note: '', joined: true, plan: null } }, requests: [] },
  ...o,
});

describe('OffloadPlan', () => {
  it("shows Fleet's steps with what they use, and Claude's words as its own, never as HTML", () => {
    const w = mount(OffloadPlan, { props: { text: PLAN } });
    expect(w.findAll('[data-test="step"]')).toHaveLength(3);
    expect(w.text()).toContain("Allow the leader's key");
    expect(w.findAll('[data-test="asks-again"]')).toHaveLength(1);
    expect(w.text()).toContain('after both Macs are set up');
    expect(w.find('[data-test="claude-says"]').text()).toContain('Claude says');
    expect(w.find('[data-test="claude-says"]').text()).toContain('<img src=x onerror=alert(1)>');
    expect(w.find('img').exists()).toBe(false);
    expect(w.text()).toContain('⟨U+202E⟩');
  });

  it("shows a plan it can't read as it was sent", () => {
    const w = mount(OffloadPlan, { props: { text: 'not json​' } });
    expect(w.text()).toContain("can't be read");
    expect(w.text()).toContain('not json⟨U+200B⟩');
  });

  it('shows a removal plan without a Claude section, and a Mac with nothing to change', () => {
    const removal = JSON.stringify({ steps: [
      { step: 'remove_pair_key', input: { path: '~/.ssh/authorized_keys', line: 'restrict ' + KEY }, why: 'Takes it out.', asks_again: true },
    ], claude_says: '' });
    const w = mount(OffloadPlan, { props: { text: removal } });
    expect(w.text()).toContain("Take out the leader's key");
    expect(w.find('[data-test="claude-says"]').exists()).toBe(false);
    const none = mount(OffloadPlan, { props: { text: JSON.stringify({ steps: [], claude_says: '' }) } });
    expect(none.find('[data-test="no-steps"]').exists()).toBe(true);
  });
});

describe('a follower plan reviewed by the leader', () => {
  it("shows the follower's facts and who reviews it, as text", () => {
    const text = JSON.stringify({ steps: [], claude_says: '', facts: {
      chip: 'arm64', macos: '26.5', cpus: 10, memory_gb: 16, disk_free_gb: 400,
      tools: { git: '2.50.1', '<b>x</b>': 'y' }, missing_tools: ['node', 'claude', 7] } });
    const w = mount(OffloadPlan, { props: { text, reviewer: 'MacBook Pro M5' } });
    const f = w.find('[data-test="facts"]');
    expect(f.text()).toContain('Apple silicon · macOS 26.5 · 10 CPUs · 16 GB memory · 400 GB free');
    expect(f.text()).toContain('Tools: git 2.50.1, <b>x</b> y');
    expect(f.find('b').exists()).toBe(false);
    expect(f.text()).toContain('Missing: node, claude');
    expect(w.find('[data-test="reviewed-by"]').text()).toBe("Claude doesn't run here: MacBook Pro M5's Claude reviews this Mac in its notes.");
    expect(w.find('[data-test="claude-says"]').exists()).toBe(false);
  });

  it('shows no facts for a plan without them, or with odd ones', () => {
    for (const facts of [undefined, [1], 'x']) {
      const w = mount(OffloadPlan, { props: { text: JSON.stringify({ steps: [], claude_says: 'notes', facts }) } });
      expect(w.find('[data-test="facts"]').exists()).toBe(false);
    }
  });
});

describe('OffloadApproval', () => {
  it('puts Deny first, counts down, and approves only once asked', async () => {
    const w = mount(OffloadApproval, { props: { request: request(), now: NOW } });
    const buttons = w.findAll('button');
    expect(buttons[0].text()).toBe('Deny');
    expect(w.find('[data-test="left"]').text()).toBe('2:05 left');
    expect(w.text()).toContain(KEY);
    expect(w.emitted('decide')).toBeUndefined();
    await w.find('[data-test="approve"]').trigger('click');
    expect(w.emitted('decide')).toEqual([[true]]);
  });

  it("can't be decided once expired", () => {
    const w = mount(OffloadApproval, { props: { request: request(), now: NOW + 200 } });
    expect(w.find('[data-test="left"]').text()).toBe('expired');
    expect(w.find('[data-test="approve"]').attributes('disabled')).toBeDefined();
    expect(w.find('[data-test="deny"]').attributes('disabled')).toBeDefined();
  });

  it('must be opened in full before approving a long one, and warns about hidden characters', async () => {
    const long = request({ text: JSON.stringify({ tool: 'fleet:make_pair_key', input: { path: 'x'.repeat(700) + '⁦tail' }, cwd: '/', reason: 'r' }) });
    const w = mount(OffloadApproval, { props: { request: long, now: NOW } });
    expect(w.find('[data-test="approve"]').attributes('disabled')).toBeDefined();
    expect(w.find('[data-test="text"]').text()).not.toContain('tail');
    expect(w.find('[data-test="hidden"]').exists()).toBe(true);
    await w.find('[data-test="open"]').trigger('click');
    expect(w.find('[data-test="approve"]').attributes('disabled')).toBeUndefined();
    expect(w.find('[data-test="text"]').text()).toContain('⟨U+2066⟩tail');
  });

  it('warns about hidden characters written as JSON escapes, and gates text with many lines', async () => {
    const escaped = request({ text: '{"tool":"fleet:make_pair_key","input":{"path":"a\\u202eb"},"cwd":"/","reason":"r"}' });
    expect(mount(OffloadApproval, { props: { request: escaped, now: NOW } }).find('[data-test="hidden"]').exists()).toBe(true);
    const tall = request({ text: JSON.stringify({ tool: 'fleet:make_pair_key', input: { path: 'ok' + '\n'.repeat(40) + 'hidden-below' }, cwd: '/', reason: 'r' }) });
    const w = mount(OffloadApproval, { props: { request: tall, now: NOW } });
    expect(w.find('[data-test="approve"]').attributes('disabled')).toBeDefined();
    expect(w.find('[data-test="text"]').text()).not.toContain('hidden-below');
    await w.find('[data-test="open"]').trigger('click');
    expect(w.find('[data-test="text"]').text()).toContain('hidden-below');
  });

  it('says what relay access opens', () => {
    const w = mount(OffloadApproval, { props: { request: request({ kind: 'relay-access', machine: 'lead', text: JSON.stringify({ key: KEY, port: 2224 }) }), now: NOW } });
    expect(w.text()).toContain('Open relay access');
    expect(w.text()).toContain("only the follower's SSH port, 2224");
  });
});

describe('OffloadSetup', () => {
  let calls;
  beforeEach(() => {
    calls = [];
    vi.stubGlobal('fetch', vi.fn(async (url, opts) => { calls.push({ url, ...opts }); return { ok: true, json: async () => ({}) }; }));
  });
  afterEach(() => vi.unstubAllGlobals());

  it('offers Update offload only on a set-up pair whose offload is stale, and starts it', async () => {
    const ready = pair('ready', { connected: true });
    expect(mount(OffloadSetup, { props: { pair: ready, now: NOW } }).find('[data-test="update-offload"]').exists()).toBe(false);
    expect(mount(OffloadSetup, { props: { pair: pair(), now: NOW, stale: true } }).find('[data-test="update-offload"]').exists()).toBe(false);
    const w = mount(OffloadSetup, { props: { pair: ready, now: NOW, stale: true } });
    await w.find('[data-test="update-offload"]').trigger('click');
    await flushPromises();
    expect(calls[0].url).toBe('/api/offload/pairs/0123456789abcdef/update');
    expect(w.emitted('changed')).toHaveLength(1);
  });

  it("leaves an offload Fleet didn't install alone, and only replaces it when asked", async () => {
    const ready = pair('ready', { connected: true });
    const w = mount(OffloadSetup, { props: { pair: ready, now: NOW, other: 'M5' } });
    expect(w.find('[data-test="update-offload"]').exists()).toBe(false);
    expect(w.find('[data-test="other-offload"]').text()).toBe("M5 runs an offload that isn't Fleet's copy, so Fleet leaves it alone.");
    expect(w.find('[data-test="replace-offload"]').attributes('title')).toContain('may be newer');
    await w.find('[data-test="replace-offload"]').trigger('click');
    await flushPromises();
    expect(calls[0].url).toBe('/api/offload/pairs/0123456789abcdef/update');
    // The follower's entry script is from an earlier Fleet: that is still an update.
    const both = mount(OffloadSetup, { props: { pair: ready, now: NOW, stale: true, other: 'M5' } });
    expect(both.find('[data-test="update-offload"]').exists()).toBe(true);
    expect(both.find('[data-test="replace-offload"]').exists()).toBe(false);
    expect(mount(OffloadSetup, { props: { pair: ready, now: NOW } }).find('[data-test="other-offload"]').exists()).toBe(false);
  });

  it('updates offload automatically unless that is turned off, and says when the relay approved', async () => {
    const ready = pair('ready', { connected: true });
    const w = mount(OffloadSetup, { props: { pair: ready, now: NOW } });
    await w.find('[data-test="details"]').trigger('click');
    const box = w.find('[data-test="auto-update"]');
    expect(box.element.checked).toBe(true); // a pair nobody set either way
    expect(w.text()).toContain('one setting for all of');
    await box.setValue(false);
    await flushPromises();
    expect(calls[0].url).toBe('/api/offload/pairs/0123456789abcdef/auto-update');
    expect(JSON.parse(calls[0].body)).toEqual({ on: false });
    const off = mount(OffloadSetup, { props: { pair: pair('ready', { connected: true, auto_update: false }), now: NOW } });
    await off.find('[data-test="details"]').trigger('click');
    expect(off.find('[data-test="auto-update"]').element.checked).toBe(false);
    const auto = pair('planned', { connected: true, run: { ...pair('planned').run, kind: 'update', auto: true } });
    expect(mount(OffloadSetup, { props: { pair: auto, now: NOW } }).find('[data-test="state"]').text()).toBe('Updating offload: approved by the relay');
    const mine = pair('planned', { connected: true, run: { ...pair('planned').run, kind: 'update' } });
    expect(mount(OffloadSetup, { props: { pair: mine, now: NOW } }).find('[data-test="state"]').text()).toContain('waiting for both plans');
  });

  it("shows the pair's ports and changes them through an update", async () => {
    const ready = pair('ready', { connected: true, forwards: [] });
    const w = mount(OffloadSetup, { props: { pair: ready, now: NOW } });
    await w.find('[data-test="details"]').trigger('click');
    expect(w.find('[data-test="ports"]').text()).toBe('None');
    for (const bad of ['22', '70000', 'x', '54329, 54329', '1.5']) {
      await w.find('[data-test="ports-input"]').setValue(bad);
      await w.find('[data-test="ports-form"]').trigger('submit');
      expect(w.find('[data-test="ports-error"]').exists()).toBe(true);
    }
    await w.find('[data-test="ports-input"]').setValue('');
    await w.find('[data-test="ports-form"]').trigger('submit');
    expect(w.find('[data-test="ports-error"]').text()).toContain('ports it has now');
    expect(calls).toHaveLength(0);
    await w.find('[data-test="ports-input"]').setValue('54329, 5432');
    await w.find('[data-test="ports-form"]').trigger('submit');
    await flushPromises();
    expect(calls[0].url).toBe('/api/offload/pairs/0123456789abcdef/update');
    expect(JSON.parse(calls[0].body)).toEqual({ forwards: [5432, 54329] });
    const changing = pair('planned', { connected: true, forwards: [], run: { ...pair('planned').run, kind: 'update', forwards: [54329] } });
    const note = mount(OffloadSetup, { props: { pair: changing, now: NOW } }).find('[data-test="ports-note"]');
    expect(note.text()).toContain('from None to 54329');
    expect(note.text()).toContain('can reach that port');
  });

  it("disables Update offload while one of the pair's Macs is busy in another run, and says why", async () => {
    const w = mount(OffloadSetup, { props: { pair: pair('ready', { connected: true }), now: NOW, stale: true, blocked: 'M5 is updating offload' } });
    expect(w.find('[data-test="update-offload"]').attributes('disabled')).toBeDefined();
    expect(w.find('[data-test="update-blocked"]').text()).toBe('Update waits: M5 is updating offload');
    await w.find('[data-test="update-offload"]').trigger('click');
    await flushPromises();
    expect(calls).toHaveLength(0);
  });

  it('holds Change ports too while a Mac of the pair is busy in another run', async () => {
    const w = mount(OffloadSetup, { props: { pair: pair('ready', { connected: true, forwards: [] }), now: NOW, blocked: 'M5 is setting up a link' } });
    await w.find('[data-test="details"]').trigger('click');
    expect(w.find('[data-test="change-ports"]').attributes('disabled')).toBeDefined();
    expect(w.find('[data-test="ports-blocked"]').text()).toBe('Waits: M5 is setting up a link');
    const free = mount(OffloadSetup, { props: { pair: pair('ready', { connected: true, forwards: [] }), now: NOW } });
    await free.find('[data-test="details"]').trigger('click');
    expect(free.find('[data-test="change-ports"]').attributes('disabled')).toBeUndefined();
  });

  it("sets whether the leader may open ports itself, and which", async () => {
    const p = pair('ready', { connected: true, forwards: [5432, 54329], allow_forwards: { on: false, only: [] },
      forward_origins: { 5432: { by: 'admin', at: 1, asked: false }, 54329: { by: 'lead', at: 2, asked: true } } });
    const w = mount(OffloadSetup, { props: { pair: p, now: NOW, labels: { lead: 'M5' } } });
    await w.find('[data-test="details"]').trigger('click');
    const ports = w.find('[data-test="ports"]').text();
    expect(ports).toContain('5432');
    expect(ports).toContain('set by admin');
    expect(ports).toContain('asked for by M5');
    expect(w.find('[data-test="save-forwarding"]').attributes('disabled')).toBeDefined();
    await w.find('[data-test="allow-forwards"]').setValue(true);
    await w.find('[data-test="allow-only"]').setValue('22');
    await w.find('[data-test="forwarding-form"]').trigger('submit');
    expect(w.find('[data-test="forwarding-error"]').exists()).toBe(true);
    expect(calls).toHaveLength(0);
    await w.find('[data-test="allow-only"]').setValue('54329, 5432');
    await w.find('[data-test="forwarding-form"]').trigger('submit');
    await flushPromises();
    expect(calls[0].url).toBe(`/api/offload/pairs/${p.id}/forwarding`);
    expect(JSON.parse(calls[0].body)).toEqual({ on: true, only: [5432, 54329] });
  });

  it('shows a port the leader asked for as it opens, and one that was not opened on a pair that still works', () => {
    const ask = (state, o = {}) => pair(state, { connected: true, run: { ...pair(state).run, kind: 'forward', asked: 54329, why: '' }, ...o });
    const going = mount(OffloadSetup, { props: { pair: ask('setting-up'), now: NOW, labels: { lead: 'M5' } } });
    expect(going.find('[data-test="state"]').text()).toBe('Opening port 54329 (asked for by M5): changing the key line');
    const failed = ask('failed');
    failed.run.why = 'Allow port forwarding is off';
    const w = mount(OffloadSetup, { props: { pair: failed, now: NOW, labels: { lead: 'M5' } } });
    expect(w.find('[data-test="state"]').text()).toBe('Ready');
    expect(w.find('[data-test="ask-failed"]').text()).toBe("Port 54329 that M5 asked for wasn't opened: Allow port forwarding is off");
    expect(w.find('[data-test="retry"]').exists()).toBe(false);
    expect(w.find('[data-test="details"]').exists()).toBe(true);
  });

  it('labels an update run, and retries a failed one as an update', async () => {
    const update = (state, o = {}) => pair(state, { connected: true, run: { ...pair(state).run, kind: 'update' }, ...o });
    const going = mount(OffloadSetup, { props: { pair: update('planned'), now: NOW } });
    expect(going.find('[data-test="state"]').text()).toBe('Updating offload: waiting for both plans to be approved');
    expect(going.find('[data-test="update-note"]').text()).toContain('keeps working with the offload it has until this finishes');
    const failed = mount(OffloadSetup, { props: { pair: update('failed'), now: NOW } });
    expect(failed.find('[data-test="state"]').text()).toBe('Offload update failed');
    expect(failed.find('[data-test="retry-install"]').exists()).toBe(false);
    expect(failed.find('[data-test="retry"]').text()).toBe('Try the update again');
    await failed.find('[data-test="retry"]').trigger('click');
    await flushPromises();
    expect(calls[0].url).toBe('/api/offload/pairs/0123456789abcdef/retry');
    expect(JSON.parse(calls[0].body)).toEqual({ install_claude: false });
  });

  it('shows a follower that needs someone as ready, with what to do in the details', async () => {
    const ready = needs => pair('ready', { connected: true, run: { ...pair('ready').run, kind: 'update', ended: NOW, needs } });
    const props = { now: NOW, labels: { follow: 'BIG' } };
    const w = mount(OffloadSetup, { props: { ...props, pair: ready('xcode, ui\nxcode: install <b>Xcode</b>\nui: log in\u202e') } });
    expect(w.find('[data-test="state"]').text()).toBe('Ready');
    expect(w.find('[data-test="needs-you"]').text()).toBe("BIG needs someone for: xcode, ui. Jobs that don't use that still run.");
    expect(w.find('[data-test="needs-rows"]').exists()).toBe(false);
    await w.find('[data-test="details"]').trigger('click');
    expect(w.findAll('[data-test="needs-rows"] li').map(li => li.text())).toEqual(['xcode: install <b>Xcode</b>', 'ui: log in⟨U+202E⟩']);
    for (const none of ['', undefined]) { // nothing needed, or a relay from before this
      expect(mount(OffloadSetup, { props: { ...props, pair: ready(none) } }).find('[data-test="needs-you"]').exists()).toBe(false);
    }
  });

  it("makes a shared leader primary, says so while it runs, and says when nobody is", async () => {
    const props = { now: NOW, labels: { lead: 'M5', follow: 'BIG' } };
    const shared = pair('ready', { connected: true, shared: true });
    const alone = mount(OffloadSetup, { props: { ...props, pair: pair('ready', { connected: true }) } });
    for (const t of ['rank', 'make-primary', 'no-primary']) expect(alone.find(`[data-test="${t}"]`).exists()).toBe(false);
    const w = mount(OffloadSetup, { props: { ...props, pair: shared, standing: { rank: 'Shared', make: true, none: true } } });
    expect(w.find('[data-test="rank"]').text()).toBe('Shared');
    expect(w.find('[data-test="no-primary"]').text()).toContain('BIG has no primary leader');
    await w.find('[data-test="make-primary"]').trigger('click');
    await flushPromises();
    expect(calls[0].url).toBe('/api/offload/pairs/0123456789abcdef/primary');
    const held = mount(OffloadSetup, { props: { ...props, pair: shared, blocked: 'M5 is updating offload', standing: { rank: 'Shared', make: true, none: false } } });
    expect(held.find('[data-test="make-primary"]').attributes('disabled')).toBeDefined();
    const run = state => pair(state, { connected: true, shared: true, run: { ...pair(state).run, kind: 'update', primary: true } });
    const going = mount(OffloadSetup, { props: { ...props, pair: run('planned') } });
    expect(going.find('[data-test="state"]').text()).toBe('Making it primary: waiting for both plans to be approved');
    expect(going.find('[data-test="update-note"]').exists()).toBe(false);
    const failed = mount(OffloadSetup, { props: { ...props, pair: run('failed') } });
    expect(failed.find('[data-test="primary-note"]').text()).toContain('may have stopped partway');
    expect(failed.find('[data-test="retry"]').text()).toBe('Try again');
  });

  it('decides a plan with the digest that was shown', async () => {
    const w = mount(OffloadSetup, { props: { pair: pair(), now: NOW } });
    expect(w.find('[data-test="state"]').text()).toContain('both plans to be approved');
    await w.find('[data-test="approve-plan"]').trigger('click');
    await flushPromises();
    expect(calls[0].url).toBe('/api/offload/pairs/0123456789abcdef/plan');
    expect(calls[0].headers['X-Fleet-Request']).toBe('1');
    expect(JSON.parse(calls[0].body)).toEqual({ run: 'fedcba9876543210', machine: 'follow', digest: 'p'.repeat(64), approve: true });
    expect(w.emitted('changed')).toHaveLength(1);
  });

  it('shows waiting requests and decides them by digest', async () => {
    const p = pair('setting-up');
    p.run.requests = [request(), request({ id: 'r2', status: 'approved', text: null })];
    const w = mount(OffloadSetup, { props: { pair: p, now: NOW } });
    expect(w.findAll('[data-test="approval"]')).toHaveLength(1);
    expect(w.find('[data-test="plan-buttons"]').exists()).toBe(false);
    await w.find('[data-test="deny"]').trigger('click');
    await flushPromises();
    expect(calls[0].url).toBe('/api/offload/pairs/0123456789abcdef/decide');
    expect(JSON.parse(calls[0].body)).toEqual({ run: 'fedcba9876543210', request: 'r1', digest: 'd'.repeat(64), approve: false });
  });

  it('pauses the buttons when the waiting list changes', async () => {
    vi.useFakeTimers();
    const p = pair('setting-up');
    p.run.requests = [request()];
    const w = mount(OffloadSetup, { props: { pair: p, now: NOW } });
    const q = pair('setting-up');
    q.run.requests = [request({ id: 'r2' })];
    await w.setProps({ pair: q });
    expect(w.find('[data-test="approve"]').attributes('disabled')).toBeDefined();
    vi.advanceTimersByTime(1100);
    await w.vm.$nextTick();
    expect(w.find('[data-test="approve"]').attributes('disabled')).toBeUndefined();
    vi.useRealTimers();
  });

  it('starts again without a review, on a leader whose Fleet can', async () => {
    const w = mount(OffloadSetup, { props: { pair: pair('failed', {}), now: NOW } });
    expect(w.find('[data-test="retry-review"]').exists()).toBe(false);
    await w.setProps({ canSkip: true });
    await w.find('[data-test="retry-install"]').setValue(true);
    await w.find('[data-test="retry-review"]').setValue('none');
    expect(w.find('[data-test="retry-install"]').exists()).toBe(false);
    await w.find('[data-test="retry"]').trigger('click');
    await flushPromises();
    expect(JSON.parse(calls[0].body)).toEqual({ install_claude: false, review: 'none' });
  });

  it("says when Claude isn't reviewing a setup", () => {
    const text = JSON.stringify({ steps: [], claude_says: '', facts: { chip: 'arm64' } });
    const w = mount(OffloadPlan, { props: { text, unreviewed: true } });
    expect(w.find('[data-test="unreviewed"]').text()).toContain("Claude didn't review this");
    expect(w.find('[data-test="reviewed-by"]').exists()).toBe(false);
    expect(mount(OffloadPlan, { props: { text } }).find('[data-test="unreviewed"]').exists()).toBe(false);
    const looking = pair('looking');
    looking.run.review = 'none';
    expect(mount(OffloadSetup, { props: { pair: looking, now: NOW } }).find('[data-test="state"]').text()).toBe('Fleet is working out what to change');
  });

  it('offers starting again after a failure, with the download choice', async () => {
    const w = mount(OffloadSetup, { props: { pair: pair('failed', {}), now: NOW } });
    await w.find('[data-test="retry-install"]').setValue(true);
    await w.find('[data-test="retry"]').trigger('click');
    await flushPromises();
    expect(calls[0].url).toBe('/api/offload/pairs/0123456789abcdef/retry');
    expect(JSON.parse(calls[0].body)).toEqual({ install_claude: true });
  });

  it('shows a set-up pair as one line, with its details and how it was set up only on request', async () => {
    const p = pair('ready', { connected: true });
    p.run.started = 1796712377;
    const w = mount(OffloadSetup, { props: { pair: p, now: NOW, labels: { lead: 'M5', follow: 'Intel' } } });
    expect(w.find('h3').text()).toBe('M5 sends jobs to Intel');
    expect(w.find('[data-test="state"]').text()).toBe('Ready');
    for (const hidden of ['summary', 'mac', 'record', 'retry']) expect(w.find(`[data-test="${hidden}"]`).exists()).toBe(false);
    expect(w.text()).not.toContain('Claude says');
    await w.find('[data-test="details"]').trigger('click');
    const summary = w.find('[data-test="summary"]').text();
    expect(summary).toContain('projects');
    expect(summary).toContain("Open, to the follower's SSH port only");
    expect(summary).toContain('by admin');
    expect(w.find('[data-test="mac"]').exists()).toBe(false);
    await w.find('[data-test="show-record"]').trigger('click');
    expect(w.findAll('[data-test="mac"]')).toHaveLength(2);
    expect(w.text()).toContain('Claude says');
  });

  it('keeps a ready pair open while a request waits', () => {
    const p = pair('ready');
    p.run.requests = [request()];
    const w = mount(OffloadSetup, { props: { pair: p, now: NOW } });
    expect(w.find('[data-test="details"]').exists()).toBe(false);
    expect(w.findAll('[data-test="approval"]')).toHaveLength(1);
  });

  it('offers each owner only what is theirs to do', async () => {
    const waiting = pair('planned', { can: ['cancel', 'remove'], allowed: true });
    waiting.run.macs.follow.decides = false;
    waiting.run.requests = [request({ decides: false, kind: 'relay-access' })];
    const w = mount(OffloadSetup, { props: { pair: waiting, now: NOW, labels: { follow: 'Studio' } } });
    expect(w.find('[data-test="approve-plan"]').exists()).toBe(false);
    expect(w.text()).toContain("for Studio's owner to decide");
    expect(w.findComponent(OffloadApproval).exists()).toBe(false);
    expect(w.get('[data-test="others-approval"]').text()).toBe("Studio's owner has a request to decide.");
    expect(w.text()).toContain('Waiting for someone else');
    expect(w.text()).toContain('Cancel');
    const ready = can => {
      const p = mount(OffloadSetup, { props: { pair: pair('ready', { can, allowed: can.length > 0, connected: true }), now: NOW, stale: true, labels: {} } });
      return [p.find('[data-test="update-offload"]').exists(), p.find('[data-test="not-allowed"]').exists()];
    };
    expect(ready(['update'])).toEqual([true, false]);
    expect(ready([])).toEqual([false, true]);
  });

  it('names a removal by what it does, and a finished one as cleaned up', () => {
    const removing = mount(OffloadSetup, { props: { pair: pair('setting-up', { removed: 2, run: { ...pair('setting-up').run, kind: 'remove' } }), now: NOW } });
    expect(removing.text()).toContain('Removing: Fleet is cleaning up');
    const done = mount(OffloadSetup, { props: { pair: pair('ready', { removed: 2, run: { ...pair('ready').run, kind: 'remove' } }), now: NOW } });
    expect(done.text()).toContain('Cleaned up');
    expect(done.text()).not.toContain('Removing:');
  });

  it('deletes a removed link once its cleanup has ended, and says when that left something behind', async () => {
    const at = (state, can = ['remove', 'delete'], removed = 2) => mount(OffloadSetup, { props: {
      pair: pair(state, { removed, can, run: { ...pair(state).run, kind: removed ? 'remove' : 'setup' } }), now: NOW } });
    expect(at('setting-up').find('[data-test="delete"]').exists()).toBe(false);
    expect(at('ready', []).find('[data-test="delete"]').exists()).toBe(false);
    expect(at('failed', ['remove', 'delete'], null).find('[data-test="delete"]').exists()).toBe(false); // it's to be removed first
    const failed = at('failed');
    await failed.get('[data-test="delete"] button').trigger('click');
    expect(failed.text()).toContain('its key may still be on the Macs');
    const done = at('ready');
    const asked = vi.fn(async () => ({ ok: true, json: async () => ({}) }));
    vi.stubGlobal('fetch', asked);
    await done.get('[data-test="delete"] button').trigger('click');
    expect(done.text()).not.toContain('may still be');
    await done.get('[data-test="confirm-yes"]').trigger('click');
    await flushPromises();
    expect(asked.mock.calls[0][0]).toBe('/api/offload/pairs/0123456789abcdef/delete');
    expect(done.emitted('changed')).toHaveLength(1);
    vi.unstubAllGlobals();
  });
});

describe('ReviewChoice', () => {
  const WORK = '0123456789abcdef';
  const answer = { lead: [{ id: '', email: 'me@example.com', plan: 'max' }, { id: WORK, email: 'work@example.com', plan: '' }] };
  let calls;
  beforeEach(() => {
    calls = [];
    vi.stubGlobal('fetch', vi.fn(async url => {
      calls.push(url);
      const id = url.split('/')[3];
      return answer[id] ? { ok: true, json: async () => ({ accounts: answer[id], available: true }) } : { ok: false, status: 502, json: async () => ({}) };
    }));
  });
  afterEach(() => vi.unstubAllGlobals());
  const options = w => w.findAll('option').map(o => o.text());

  it("offers the leader's own accounts to its owner, and forgets the choice with another leader", async () => {
    const w = mount(ReviewChoice, { props: { leader: 'lead', owned: true, canSkip: true, 'onUpdate:modelValue': v => w.setProps({ modelValue: v }) } });
    expect(options(w)).toEqual(['Claude on the leader', 'Looking for other accounts…', 'No review']);
    await flushPromises();
    expect(options(w)).toEqual(['Claude as me@example.com (Max)', 'Claude as work@example.com', 'No review']);
    await w.setValue(WORK);
    expect(w.props('modelValue')).toBe(WORK);
    await w.setProps({ leader: 'old' });
    await flushPromises();
    expect(w.props('modelValue')).toBe('');
    expect(options(w)).toEqual(['Claude on the leader', 'No review']); // it didn't answer: the rest can still be chosen
  });

  it("doesn't ask about a Mac that isn't theirs", async () => {
    const w = mount(ReviewChoice, { props: { leader: 'lead', canSkip: true } });
    await flushPromises();
    expect([calls, options(w)]).toEqual([[], ['Claude on the leader', 'No review']]);
  });

  it('starts a failed setup again with another account, which may still need Claude downloaded', async () => {
    const w = mount(OffloadSetup, { props: { pair: pair('failed', {}), now: NOW, ownsLeader: true } });
    await flushPromises();
    await w.find('[data-test="retry-install"]').setValue(true);
    await w.find('[data-test="retry-review"]').setValue(WORK);
    const sent = vi.fn(async () => ({ ok: true, json: async () => ({}) }));
    vi.stubGlobal('fetch', sent);
    await w.find('[data-test="retry"]').trigger('click');
    await flushPromises();
    expect(JSON.parse(sent.mock.calls[0][1].body)).toEqual({ install_claude: true, review: WORK });
  });
});

describe('OffloadPairs', () => {
  let calls, pairs;
  beforeEach(() => {
    calls = [];
    pairs = [pair('setting-up', { leader: 'busy', follower: 'other' })];
    pairs[0].run.macs = { busy: { role: 'leader', joined: true, plan: null }, other: { role: 'follower', joined: true, plan: null } };
    pairs[0].run.requests = [{ ...request(), expires: Date.now() / 1000 + 300 }];
    vi.stubGlobal('fetch', vi.fn(async (url, opts) => {
      calls.push({ url, ...opts });
      return { ok: true, json: async () => (url === '/api/offload' ? { pairs } : {}) };
    }));
  });
  afterEach(() => vi.unstubAllGlobals());

  const machines = [
    { id: 'lead', label: 'M5', online: true, mode: 'native' }, { id: 'follow', label: 'Pro', online: true, mode: 'both' },
    { id: 'off', label: 'Off', online: false }, { id: 'box', label: 'Box', online: true, mode: 'container' },
    { id: 'busy', label: 'Busy', online: true },
  ];

  it("says why a Mac can't be chosen, and starts setup with the choices", async () => {
    const w = mount(OffloadPairs, { props: { machines } });
    await flushPromises();
    expect(w.emitted('waiting').at(-1)).toEqual([1]);
    await w.find('[data-test="add"]').trigger('click');
    expect(w.find('[data-test="trust"]').text()).toContain('run anything on the follower');
    const options = w.find('[data-test="leader"]').findAll('option').map(o => [o.text(), o.attributes('disabled') !== undefined]);
    expect(options).toContainEqual(['Off (offline)', true]);
    expect(options).toContainEqual(['Box (only runs containers)', true]);
    expect(options).toContainEqual(['Busy (setting up a link)', true]);
    expect(options).toContainEqual(['M5', false]);
    expect(w.find('[data-test="start"]').attributes('disabled')).toBeDefined();
    await w.find('[data-test="leader"]').setValue('lead');
    await w.find('[data-test="follower"]').setValue('follow');
    // No folders are offered until someone names them; an empty field isn't flagged as a mistake yet.
    expect(w.find('[data-test="folders"]').element.value).toBe('');
    expect(w.find('[data-test="start"]').attributes('disabled')).toBeDefined();
    expect(w.text()).not.toContain('Names of folders, separated by commas');
    await w.find('[data-test="folders"]').setValue('projects, ../x');
    expect(w.text()).toContain('Names of folders, separated by commas');
    expect(w.find('[data-test="start"]').attributes('disabled')).toBeDefined();
    await w.find('[data-test="folders"]').setValue('projects, code');
    await w.find('[data-test="install-claude"]').setValue(true);
    const none = () => w.find('[data-test="review"]').findAll('option')[1];
    expect(none().attributes('disabled')).toBeDefined();
    expect(none().text()).toContain('update Fleet on the leader first');
    await w.setProps({ machines: machines.map(m => ({ ...m, offload_no_review: true })) });
    await w.find('[data-test="review"]').setValue('none');
    expect(w.find('[data-test="review-note"]').text()).toContain("Claude isn't used");
    expect(w.find('[data-test="install-claude"]').exists()).toBe(false);
    await w.setProps({ machines });
    expect(w.find('[data-test="review"]').element.value).toBe('');
    await w.find('[data-test="new-pair"]').trigger('submit');
    await flushPromises();
    const create = calls.find(c => c.url === '/api/offload/pairs');
    expect(JSON.parse(create.body)).toEqual({ leader: 'lead', follower: 'follow', folders: ['projects', 'code'], docker: false, install_claude: true });
    w.unmount();
  });

  it('lets a follower with a leader be chosen again, and says the new one is shared', async () => {
    pairs = [pair('ready', { leader: 'busy', follower: 'follow', connected: true })];
    const w = mount(OffloadPairs, { props: { machines } });
    await flushPromises();
    await w.find('[data-test="add"]').trigger('click');
    await w.find('[data-test="follower"]').setValue('follow');
    expect(w.find('[data-test="sharing"]').text()).toContain('Pro already runs jobs for Busy');
    const leaders = w.find('[data-test="leader"]').findAll('option').map(o => o.text());
    expect(leaders).toContain('Busy (already leads Pro)');
    expect(leaders).toContain('M5');
    w.unmount();
  });

  it("holds a pair's Update offload while one of its Macs updates another pair, and keeps that Mac out of a new pair", async () => {
    const updating = pair('setting-up', { id: 'a'.repeat(16), leader: 'lead', follower: 'busy', connected: true });
    updating.run = { ...updating.run, kind: 'update', macs: {} };
    const other = pair('ready', { id: 'b'.repeat(16), leader: 'lead', follower: 'follow', connected: true });
    pairs = [updating, other];
    const stale = machines.map(m => ({ ...m, offload_stale: true }));
    const w = mount(OffloadPairs, { props: { machines: stale } });
    await flushPromises();
    const buttons = w.findAll('[data-test="update-offload"]');
    expect(buttons).toHaveLength(1);
    expect(buttons[0].attributes('disabled')).toBeDefined();
    expect(w.find('[data-test="update-blocked"]').text()).toBe('Update waits: M5 is updating offload');
    await w.find('[data-test="add"]').trigger('click');
    const options = w.find('[data-test="leader"]').findAll('option').map(o => [o.text(), o.attributes('disabled') !== undefined]);
    expect(options).toContainEqual(['M5 (updating offload)', true]);
    expect(options).toContainEqual(['Pro (follows M5)', true]);
    pairs = [{ ...updating, run: { ...updating.run, state: 'ready' } }, other];
    w.unmount();
    const after = mount(OffloadPairs, { props: { machines: stale } });
    await flushPromises();
    expect(after.findAll('[data-test="update-offload"]').every(b => b.attributes('disabled') === undefined)).toBe(true);
    after.unmount();
  });
});
