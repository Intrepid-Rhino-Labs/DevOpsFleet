import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { flushPromises, mount } from '@vue/test-utils';
import MachineCards from './MachineCards.vue';

const now = Math.floor(Date.now() / 1000);
const machines = () => [
  {
    id: 'mbp', label: 'MacBook Pro', detail: 'home', online: true, mine: true, owner: { id: 'me', name: 'Me' },
    system: { cpu: 12.5, mem_used: 8e9, mem_total: 16e9, disk_used: 1e11, disk_total: 5e11, load: [1.2, 9, 15], cpus: 12, uptime: 90000, console_user: 'ada' },
    sessions: [{ id: 'abc123', title: 'vim', started: now - 60, viewers: 1 }, { id: 'def456', title: '', started: now - 10, viewers: 0 }],
    screens: [{ id: 60698, kind: 'native', from: '1.2.3.4', since: now - 30 }],
  },
  { id: 'spare', label: 'Spare', detail: '', online: false, system: null, sessions: [], screens: null },
  { id: 'lender', label: 'Lender', detail: '', mode: 'container', online: true, system: { cpu: 3 }, sessions: [], screens: null,
    compute: { vm: 'running', cpus: 4, memory_gib: 8, boxes: 2 } },
  { id: 'anns', label: "Ann's Air", online: true, owner: { id: 'a', name: 'Ann' }, mine: false, may: [], sessions: [], screens: null, system: null },
  { id: 'studio', label: 'Studio', online: true, owner: { id: 'a', name: 'Ann' }, mine: false, may: ['screen'], sessions: [], screens: [], system: null },
];

class FakeWS {
  static urls = [];
  constructor(url) { FakeWS.urls.push(url); this.l = {}; setTimeout(() => this.l.close?.(), 0); }
  addEventListener(t, f) { this.l[t] = f; }
}

const card = (w, id) => w.find(`[data-machine="${id}"]`);

describe('MachineCards', () => {
  beforeEach(() => {
    FakeWS.urls = [];
    vi.stubGlobal('WebSocket', FakeWS);
    vi.stubGlobal('fetch', vi.fn(async () => ({ ok: true, json: async () => ({}) })));
  });
  afterEach(() => vi.unstubAllGlobals());

  it('links to Fleet Terminal only on a Mac that says it lets this person in, while it is online', () => {
    const list = machines();
    expect(mount(MachineCards, { props: { machines: list } }).find('[data-test="open-fterm"]').exists()).toBe(false);
    list[0].fterm = list[1].fterm = { interface: 1 };
    const links = mount(MachineCards, { props: { machines: list } }).findAll('[data-test="open-fterm"]');
    expect(links.map(l => l.attributes('href'))).toEqual(['/mbp/ft/']);
  });

  it('offers only Fleet Terminal on a Mac that shares only that, to its owner', () => {
    const mac = { id: 'air', label: 'Air', mode: 'terminals', online: true, mine: true, owner: { id: 'me', name: 'Me' }, may: [], sessions: [], screens: null, system: null };
    const show = more => mount(MachineCards, { props: { machines: [{ ...mac, ...more }] } });
    const on = show({ fterm: { interface: 2 } });
    expect(on.find('[data-test="open-fterm"]').attributes('href')).toBe('/air/ft/');
    expect(on.find('[data-test="open-terminal"]').exists()).toBe(false);
    expect(on.text()).not.toContain('Screen');
    expect(on.text()).not.toContain("you can't use it");
    expect(on.find('[data-test="compute"]').text()).toBe('Fleet Terminal only');
    const off = show({});
    expect(off.find('[data-test="open-fterm"]').exists()).toBe(false);
    expect(off.find('[data-test="compute"]').text()).toBe('Fleet Terminal only · turned off on the Mac');
    const anns = show({ mine: false, owner: { id: 'a', name: 'Ann' } });
    expect(anns.find('[data-test="open-fterm"]').exists()).toBe(false);
    expect(anns.text()).toContain("you can't use it");
    expect(anns.find('[data-test="compute"]').text()).toBe('Fleet Terminal only');
  });

  it('is a list with one card per machine', () => {
    const w = mount(MachineCards, { props: { machines: machines() } });
    expect(w.find('ul[aria-label="Machines"]').exists()).toBe(true);
    expect(w.findAll('[data-machine]').map(c => c.attributes('data-machine'))).toEqual(['mbp', 'spare', 'lender', 'anns', 'studio']);
  });

  it("puts a Mac's numbers on one line", () => {
    const w = mount(MachineCards, { props: { machines: machines() } });
    expect(card(w, 'mbp').find('[data-test="stats"]').text()).toBe('CPU 13% · Memory 50% · Disk 20% · Load 0.10 · up 1d 1h');
    expect(card(w, 'spare').find('[data-test="stats"]').exists()).toBe(false);
    expect(card(w, 'mbp').text()).toContain('at the Mac: ada');
  });

  it('shows Terminal and Screen as far as the person may use them', () => {
    const w = mount(MachineCards, { props: { machines: machines() } });
    const term = id => card(w, id).find('[data-test="open-terminal"]');
    expect(term('mbp').attributes('href')).toBe('/mbp/');
    expect(term('mbp').attributes('aria-disabled')).toBeUndefined();
    expect(term('spare').attributes('aria-disabled')).toBe('true');
    expect(term('studio').attributes('href')).toBeUndefined();
    expect(term('studio').attributes('title')).toContain('Ask Ann');
    expect(card(w, 'studio').find('[data-test="screen-share"]').attributes('disabled')).toBeUndefined();
    expect(card(w, 'anns').find('[data-test="screen-share"]').attributes('disabled')).toBeDefined();
    expect(card(w, 'anns').text()).toContain("Owner: Ann · you can't use it");
    expect(term('lender').exists()).toBe(false);
    expect(card(w, 'lender').find('[data-test="compute"]').text()).toBe('runs containers · VM running · 4 CPU · 8 GiB · 2 boxes');
  });

  it('lists open sessions, each opening its tab, and ends one after a confirmation', async () => {
    const w = mount(MachineCards, { props: { machines: machines() } });
    const rows = card(w, 'mbp').findAll('[data-test="session-row"]');
    expect(rows.map(r => r.find('a').attributes('href'))).toEqual(['/mbp/#s=abc123', '/mbp/#s=def456']);
    expect(rows[1].text()).toContain('shell');
    expect(rows[0].text()).toContain('1 viewing');
    await rows[0].find('button').trigger('click');
    await rows[0].find('button').trigger('click');
    await new Promise(r => setTimeout(r, 5));
    await flushPromises();
    expect(FakeWS.urls).toEqual([expect.stringContaining('session=abc123&action=kill')]);
    expect(w.emitted('changed')).toBeTruthy();
    expect(card(w, 'spare').find('[data-test="session-row"]').exists()).toBe(false);
  });

  it('opens screen shares and details on demand', async () => {
    const w = mount(MachineCards, { props: { machines: machines() } });
    const c = card(w, 'mbp');
    expect(c.find('[data-test="screen-row"]').exists()).toBe(false);
    await c.find('[data-test="toggle-screens"]').trigger('click');
    expect(c.find('[data-test="toggle-screens"]').attributes('aria-expanded')).toBe('true');
    expect(c.find('[data-test="screen-row"]').text()).toContain('Screen Sharing app');
    const spare = card(w, 'spare');
    await spare.find('[data-test="toggle-details"]').trigger('click');
    expect(spare.find('[data-test="machine-details"]').element.tagName).toBe('DIV');
    expect(card(w, 'studio').find('[data-test="toggle-screens"]').exists()).toBe(false);
  });

  it('shows the jobs of a Mac that runs them for a leader', async () => {
    const ms = machines();
    ms[0].offload_jobs = [{ id: 'j1', command: 'npm test', repo: 'web', started: now - 5 }];
    const w = mount(MachineCards, { props: { machines: ms, pairs: [{ id: 'p', leader: 'spare', follower: 'mbp', removed: null, run: { state: 'ready' } }] } });
    const c = card(w, 'mbp');
    await c.find('[data-test="toggle-jobs"]').trigger('click');
    expect(c.findAll('[data-test="job-row"]')).toHaveLength(1);
    expect(card(w, 'studio').find('[data-test="toggle-jobs"]').exists()).toBe(false);
  });
});
