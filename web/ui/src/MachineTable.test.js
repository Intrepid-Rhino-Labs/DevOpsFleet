import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { flushPromises, mount } from '@vue/test-utils';
import { ref } from 'vue';
import MachineTable from './MachineTable.vue';

const now = Math.floor(Date.now() / 1000);
const machines = () => [
  {
    id: 'mbp', label: 'MacBook Pro', detail: 'home', online: true,
    system: { cpu: 12.5, mem_used: 8e9, mem_total: 16e9, disk_used: 1e11, disk_total: 5e11, load: [1.2, 9, 15], cpus: 12, uptime: 90000, console_user: 'ada' },
    sessions: [{ id: 'abc123', title: 'vim', started: now - 60, viewers: 1 }, { id: 'def456', title: '', started: now - 10, viewers: 0 }],
    screens: [{ id: 60698, kind: 'native', from: '1.2.3.4', since: now - 30 }],
  },
  { id: 'spare', label: 'Spare', detail: '', online: false, system: null, sessions: [], screens: null },
  { id: 'lender', label: 'Lender', detail: '', mode: 'container', online: true, system: { cpu: 3 }, sessions: [], screens: null,
    compute: { vm: 'running', cpus: 4, memory_gib: 8, boxes: 2 } },
];

class FakeWS {
  static urls = [];
  constructor(url) { FakeWS.urls.push(url); this.l = {}; setTimeout(() => this.l.close?.(), 0); }
  addEventListener(t, f) { this.l[t] = f; }
}

describe('MachineTable', () => {
  beforeEach(() => {
    FakeWS.urls = [];
    vi.stubGlobal('WebSocket', FakeWS);
    vi.stubGlobal('fetch', vi.fn(async () => ({ ok: true, json: async () => ({ ended: 60698 }) })));
  });
  afterEach(() => vi.unstubAllGlobals());

  it('links to Fleet Terminal only on a Mac that says it lets this person in, while it is online', () => {
    const list = machines();
    expect(mount(MachineTable, { props: { machines: list } }).find('[data-test="open-fterm"]').exists()).toBe(false);
    list[0].fterm = list[1].fterm = { interface: 1 };
    const links = mount(MachineTable, { props: { machines: list } }).findAll('[data-test="open-fterm"]');
    expect(links.map(l => l.attributes('href'))).toEqual(['/mbp/ft/']);
  });

  it('offers only Fleet Terminal on a Mac that shares only that', async () => {
    const mac = { id: 'air', label: 'Air', mode: 'terminals', online: true, mine: true, owner: { id: 'me', name: 'Me' }, may: [], sessions: [], screens: null, system: null, fterm: { interface: 2 } };
    const w = mount(MachineTable, { props: { machines: [mac] } });
    expect(w.findAll('[data-test="open-fterm"]').map(a => a.attributes('href'))).toEqual(['/air/ft/']);
    expect(w.find('[data-test="open-terminal"]').exists()).toBe(false);
    expect(w.find('[data-test="toggle-sessions"]').attributes('disabled')).toBeDefined();
    await w.find('[data-test="toggle-details"]').trigger('click');
    const details = w.find('[data-test="machine-details"]').text();
    expect(details).toContain('only with you');
    expect(details).not.toContain('Offload');
    expect(w.find('[data-test="auto-update-fleet"]').exists()).toBe(false);
  });

  it('a container-only Mac shows its VM and no terminal or screen actions', () => {
    const w = mount(MachineTable, { props: { machines: machines() } });
    const row = w.find('[data-machine="lender"]');
    expect(row.find('[data-test="compute"]').text()).toBe('runs containers · VM running · 4 CPU · 8 GiB · 2 boxes');
    expect(row.find('[data-test="open-terminal"]').exists()).toBe(false);
    expect(row.find('[data-test="toggle-sessions"]').attributes('disabled')).toBeDefined();
    expect(w.find('[data-machine="mbp"] [data-test="compute"]').exists()).toBe(false);
    expect(w.find('[data-machine="mbp"] [data-test="open-terminal"]').exists()).toBe(true);
  });

  it('renders one row per machine with stats', () => {
    const w = mount(MachineTable, { props: { machines: machines() } });
    const up = w.find('[data-machine="mbp"]');
    expect(up.text()).toContain('MacBook Pro');
    expect(up.text()).toContain('13%');
    expect(up.text()).toContain('50%');
    const loadCell = up.find('[data-test="load"]');
    const values = loadCell.findAll('[data-test="load-value"]');
    expect(values.map(v => v.text())).toEqual(['0.10', '0.75', '1.25']);
    expect(values.map(v => v.classes().find(c => c.startsWith('text-(')))).toEqual(
      ['text-(--color-text)', 'text-(--color-warn)', 'text-(--color-danger)']);
    const fills = loadCell.findAll('[data-test="bar"] > div');
    expect(fills.map(f => f.attributes('style'))).toEqual(['width: 10%;', 'width: 75%;', 'width: 100%;']);
    expect(fills.map(f => f.classes().find(c => c.startsWith('bg-')))).toEqual(
      ['bg-(--color-ok)', 'bg-(--color-warn)', 'bg-(--color-danger)']);
    expect(loadCell.attributes('title')).toBe(
      'Load average (1, 5, 15 min): 1.20 9.00 15.00 across 12 hardware threads. 1.00 = full capacity.');
    expect(up.text()).toContain('1d 1h');
    expect(up.text()).toContain('at the Mac: ada');
    expect(up.find('[data-test="toggle-sessions"]').text()).toContain('2');
    expect(up.find('[data-test="open-terminal"]').attributes('href')).toBe('/mbp/');
    expect(up.find('[data-test="open-terminal"]').text()).toBe('Terminal');
    expect(up.text()).toContain('7.5 / 14.9 GB');
    expect(up.find('[data-test="new-session"]').exists()).toBe(false);
  });

  it('disables actions for an offline machine', () => {
    const w = mount(MachineTable, { props: { machines: machines() } });
    const off = w.find('[data-machine="spare"]');
    expect(off.find('[data-test="open-terminal"]').attributes('aria-disabled')).toBe('true');
    expect(off.find('[data-test="toggle-sessions"]').attributes('disabled')).toBeDefined();
    expect(off.find('[data-test="screen-share"]').attributes('disabled')).toBeDefined();
    expect(off.text()).toContain('—');
  });

  it('expands sessions and terminates one only after confirmation', async () => {
    const w = mount(MachineTable, { props: { machines: machines() } });
    await w.find('[data-machine="mbp"] [data-test="toggle-sessions"]').trigger('click');
    const rows = w.findAll('[data-test="session-row"]');
    expect(rows).toHaveLength(2);
    expect(rows[0].find('a').attributes('href')).toBe('/mbp/#s=abc123');

    await rows[0].find('button.btn-danger').trigger('click');
    expect(FakeWS.urls).toHaveLength(0);
    await rows[0].find('[data-test="confirm-yes"]').trigger('click');
    await flushPromises();
    await new Promise(r => setTimeout(r, 5));
    expect(FakeWS.urls).toEqual(['ws://localhost:3000/mbp/ws?session=abc123&action=kill']);
    expect(w.emitted('changed')).toHaveLength(1);
  });

  it('expands screens and ends one through the API', async () => {
    const w = mount(MachineTable, { props: { machines: machines() } });
    await w.find('[data-machine="mbp"] [data-test="toggle-screens"]').trigger('click');
    const row = w.find('[data-test="screen-row"]');
    expect(row.text()).toContain('Screen Sharing app');
    expect(row.text()).toContain('from 1.2.3.4');
    await row.find('button.btn-danger').trigger('click');
    await row.find('[data-test="confirm-yes"]').trigger('click');
    await flushPromises();
    expect(fetch).toHaveBeenCalledWith('/api/machines/mbp/screens/60698/end',
      { method: 'POST', headers: { 'X-Fleet-Request': '1' } });
    expect(w.emitted('changed')).toHaveLength(1);
  });

  it('notes which Mac offloads to which, under its name', () => {
    const pairs = [{ leader: 'mbp', follower: 'spare', removed: null, run: { state: 'ready', requests: [] } }];
    const w = mount(MachineTable, { props: { machines: machines(), pairs } });
    const note = id => w.find(`tr[data-machine="${id}"] [data-test="offload-note"]`);
    expect(note('mbp').text()).toBe('Offloads work to Spare');
    expect(note('spare').text()).toBe('Runs offloaded work for MacBook Pro');
    expect(note('lender').exists()).toBe(false);
  });

  it("lists the jobs a follower runs for its leader in a Jobs column, as text", async () => {
    const pairs = [{ leader: 'mbp', follower: 'spare', removed: null, run: { state: 'ready', requests: [] } }];
    const ms = machines();
    ms[1] = { ...ms[1], online: true, checked: 2000, offload_jobs: [
      { id: 'aaaaaaaaaaaa', repo: 'projects/app', command: 'npm test <b>x</b>', agent: false, started: 1700, timeout: 1800 },
      { id: 'bbbbbbbbbbbb', repo: 'projects/fleet', command: '', agent: true, started: 1990, timeout: null }] };
    const w = mount(MachineTable, { props: { machines: ms, pairs } });
    const row = w.find('tr[data-machine="spare"]');
    expect(row.find('[data-test="offload-note"]').text()).toBe('Running 2 jobs for MacBook Pro');
    expect(row.find('[data-test="offload-job"]').exists()).toBe(false); // in the Jobs column now, not under the name
    const toggle = row.find('[data-test="toggle-jobs"]');
    expect(toggle.text()).toContain('2');
    expect(w.findAll('[data-test="job-row"]')).toHaveLength(0);
    await toggle.trigger('click');
    const jobs = w.findAll('[data-test="job-row"]');
    expect(jobs.map(j => j.findAll('span').map(s => s.text()))).toEqual([['npm test <b>x</b>', 'projects/app', 'from MacBook Pro', '5m of 30m'],
      ['Claude agent', 'projects/fleet', 'from MacBook Pro', '10s']]);
    expect(w.find('tbody b').exists()).toBe(false);
    expect(w.find('tr[data-machine="mbp"] [data-test="offload-note"]').text()).toBe('Offloads work to Spare (2 running)');
    // A leader runs no jobs itself: its column is a dash.
    expect(w.find('tr[data-machine="mbp"] [data-test="toggle-jobs"]').attributes('disabled')).toBeDefined();
    ms[1] = { ...ms[1], offload_jobs: [] };
    const idle = mount(MachineTable, { props: { machines: ms, pairs } });
    const t2 = idle.find('tr[data-machine="spare"] [data-test="toggle-jobs"]');
    expect(t2.text()).toContain('0');
    await t2.trigger('click');
    expect(idle.text()).toContain('No jobs running.');
  });

  it('says who sent each job, running or ended, and from which Mac', async () => {
    const run = { state: 'ready', requests: [] };
    const pairs = [{ leader: 'mbp', follower: 'spare', removed: null, run }, { leader: 'tays', follower: 'spare', removed: null, shared: true, run }];
    const base = { agent: false, repo: 'r', started: 1700, timeout: 1800 };
    const jobs = [{ ...base, id: 'a'.repeat(12), command: 'mine', leader: 'mbp' }, { ...base, id: 'b'.repeat(12), command: 'theirs', leader: 'tays' },
      { ...base, id: 'c'.repeat(12), command: 'gone', leader: 'old-mac' }, { ...base, id: 'd'.repeat(12), command: 'unsaid' }];
    const ms = machines();
    ms[0] = { ...ms[0], mine: true, owner: { id: 'j', name: 'Jo' } };
    ms[1] = { ...ms[1], online: true, checked: 2000, offload_jobs: jobs };
    ms.push({ ...ms[0], id: 'tays', label: "Tay's Mac", mine: false, may: [], owner: { id: 't', name: 'Tay' } });
    vi.stubGlobal('fetch', vi.fn(async () => ({ ok: true, json: async () => ({ available: true, running: jobs,
      recent: jobs.map(j => ({ ...j, state: 'passed', exit: 0, ended: 1800, note: '' })) }) })));
    const w = mount(MachineTable, { props: { machines: ms, pairs } });
    await w.get('tr[data-machine="spare"] [data-test="toggle-jobs"]').trigger('click');
    const want = ['by you from MacBook Pro', "by Tay from Tay's Mac", 'from old-mac', ''];
    const said = rows => rows.map(r => (r.find('[data-test="sent-by"]').exists() ? r.get('[data-test="sent-by"]').text() : ''));
    expect(said(w.findAll('[data-test="job-row"]'))).toEqual(want);
    await w.get('tr[data-machine="spare"] [data-test="toggle-details"]').trigger('click');
    await flushPromises();
    expect(said(w.findAll('[data-test="running"] li'))).toEqual(want);
    expect(said(w.findAll('[data-test="recent-job"]'))).toEqual(want);
  });

  it("opens a Mac's details and its jobs from its name, read from the relay", async () => {
    const reply = { available: true, running: [{ id: 'aaaaaaaaaaaa', repo: 'projects/app', command: 'npm test', agent: false, started: now - 60, timeout: 1800 }],
      recent: [{ id: 'bbbbbbbbbbbb', repo: 'projects/fleet', command: 'go test ./... <b>', agent: false, started: now - 600, ended: now - 300,
        timeout: 1800, state: 'failed', exit: 1, note: 'FAIL internal/x' }] };
    vi.stubGlobal('fetch', vi.fn(async () => ({ ok: true, json: async () => reply })));
    const pairs = [{ leader: 'spare', follower: 'mbp', removed: null, run: { state: 'ready', requests: [] } }];
    const w = mount(MachineTable, { props: { machines: machines().map(m => ({ ...m, checked: now })), pairs } });
    expect(w.find('[data-test="machine-details"]').exists()).toBe(false);
    await w.find('tr[data-machine="mbp"] [data-test="toggle-details"]').trigger('click');
    await flushPromises();
    expect(fetch).toHaveBeenCalledWith('/api/machines/mbp/jobs', { cache: 'no-store' });
    const d = w.find('[data-test="machine-details"]');
    expect(d.find('[data-test="facts"]').text()).toContain('At the Mac');
    expect(d.find('[data-test="role"]').text()).toBe('Follower: runs jobs for Spare');
    expect(d.find('[data-test="running"]').text()).toContain('npm test');
    const job = d.find('[data-test="recent-job"]');
    expect(job.text()).toContain('Failed (exit 1)');
    expect(job.text()).toContain('go test ./... <b>');
    expect(job.text()).toContain('FAIL internal/x');
    expect(job.find('b').exists()).toBe(false);
    await w.find('tr[data-machine="mbp"] [data-test="toggle-details"]').trigger('click');
    expect(w.find('[data-test="machine-details"]').exists()).toBe(false);
  });

  it('lets an admin set a Mac to install new Fleet releases by itself', async () => {
    const calls = [];
    vi.stubGlobal('fetch', vi.fn(async (url, opts) => {
      calls.push([url, opts?.method, opts?.body]);
      return { ok: true, json: async () => (String(url).endsWith('/jobs') ? { available: true, running: [], recent: [] } : { auto_update: true }) };
    }));
    const ms = machines().map(m => ({ ...m, checked: now, version: m.id === 'mbp' ? '0.2.35' : null, auto_update: false }));
    const w = mount(MachineTable, { props: { machines: ms, pairs: [] } });
    await w.find('tr[data-machine="mbp"] [data-test="toggle-details"]').trigger('click');
    await flushPromises();
    const box = w.find('[data-test="auto-update-fleet"]');
    expect(box.element.checked).toBe(false);
    await box.setValue(true);
    await flushPromises();
    expect(calls).toContainEqual(['/api/machines/mbp/auto-update', 'POST', JSON.stringify({ on: true })]);
    expect(w.emitted('changed')).toHaveLength(1);
    // The saved choice shows; a Mac too old to say its version, and a member, get no switch.
    await w.setProps({ machines: ms.map(m => ({ ...m, auto_update: m.id === 'mbp' })) });
    expect(w.find('[data-test="auto-update-fleet"]').element.checked).toBe(true);
    await w.find('tr[data-machine="lender"] [data-test="toggle-details"]').trigger('click');
    await flushPromises();
    expect(w.findAll('[data-test="auto-update-fleet"]')).toHaveLength(1);
    const member = mount(MachineTable, { props: { machines: ms, pairs: [] }, global: { provide: { isAdmin: ref(false) } } });
    await member.find('tr[data-machine="mbp"] [data-test="toggle-details"]').trigger('click');
    await flushPromises();
    expect(member.find('[data-test="auto-update-fleet"]').exists()).toBe(false);
  });

  it("offers only what the Mac's owner allows, and says whom to ask", async () => {
    const [mbp] = machines();
    const ann = { id: 'a', name: 'Ann' };
    const ms = [
      { ...mbp, id: 'mine', owner: { id: 'me', name: 'Me' }, mine: true, may: ['terminal', 'screen', 'offload'] },
      { ...mbp, id: 'seen', owner: ann, mine: false, may: ['screen'], screens: [{ ...mbp.screens[0], who: 'Ann', can_end: false }] },
      { id: 'shut', label: 'Shut', online: true, owner: ann, mine: false, may: [], sessions: [], screens: null, system: { cpu: 42, uptime: 7200 } },
      { id: 'lost', label: 'Lost', online: true, owner: null, mine: false, may: [], sessions: [], screens: null, system: null },
    ];
    const w = mount(MachineTable, { props: { machines: ms }, global: { provide: { isAdmin: ref(false) } } });
    const row = id => w.find(`tr[data-machine="${id}"]`);
    const off = (id, what) => row(id).get(`[data-test="${what}"]`).attributes(what === 'open-terminal' ? 'aria-disabled' : 'disabled') !== undefined;
    expect(['mine', 'seen', 'shut', 'lost'].map(id => row(id).get('[data-test="owner"]').text())).toEqual(
      ['Yours', 'Owner: Ann', "Owner: Ann · you can't use it", "No owner · you can't use it"]);
    expect(['mine', 'seen', 'shut'].map(id => [off(id, 'open-terminal'), off(id, 'screen-share')])).toEqual([[false, false], [true, false], [true, true]]);
    expect(row('seen').get('[data-test="open-terminal"]').attributes('href')).toBeUndefined();
    expect(row('shut').get('[data-test="open-terminal"]').attributes('title')).toContain('Ask Ann, who owns it');
    expect(off('shut', 'toggle-sessions')).toBe(true);
    expect(row('shut').text()).toContain('42%'); // how busy it is shows, though nothing else does
    expect(['mine', 'seen'].map(id => row(id).find('[data-test="machine-menu"]').exists())).toEqual([true, false]);
    await row('seen').get('[data-test="toggle-screens"]').trigger('click');
    expect(w.get('[data-test="screen-row"]').text()).toContain('Ann');
    expect(w.get('[data-test="screen-row"]').text()).not.toContain('End');
    fetch.mockClear();
    await row('shut').get('[data-test="toggle-details"]').trigger('click');
    await flushPromises();
    expect(w.get('[data-test="not-allowed"]').text()).toContain('Ask Ann, who owns it.');
    expect(w.find('[data-test="access"]').exists()).toBe(false);
    expect(w.find('[data-test="role"]').exists()).toBe(false);
    expect(row('shut').text()).not.toContain('Fleet 0.2.8');
    expect(fetch).not.toHaveBeenCalled(); // its jobs would be refused
  });

  it('pages recent jobs ten at a time, newest first', async () => {
    const recent = Array.from({ length: 23 }, (_, i) => ({ id: i.toString(16).padStart(12, '0'), repo: 'r', command: `job ${i}`,
      agent: false, started: now - 100, ended: now - 50, timeout: 60, state: 'passed', exit: 0, note: '' }));
    vi.stubGlobal('fetch', vi.fn(async () => ({ ok: true, json: async () => ({ available: true, running: [], recent }) })));
    const w = mount(MachineTable, { props: { machines: machines() } });
    await w.find('tr[data-machine="mbp"] [data-test="toggle-details"]').trigger('click');
    await flushPromises();
    const jobs = () => w.findAll('[data-test="recent-job"]').map(j => j.find('.font-mono').text());
    expect(jobs()).toHaveLength(10);
    expect(jobs()[0]).toBe('job 0');
    expect(w.find('[data-test="page"]').text()).toBe('1–10 of 23');
    expect(w.find('[data-test="newer"]').attributes('disabled')).toBeDefined();
    await w.find('[data-test="older"]').trigger('click');
    await w.find('[data-test="older"]').trigger('click');
    expect(jobs()).toEqual(['job 20', 'job 21', 'job 22']);
    expect(w.find('[data-test="page"]').text()).toBe('21–23 of 23');
    expect(w.find('[data-test="older"]').attributes('disabled')).toBeDefined();
    await w.find('[data-test="newer"]').trigger('click');
    expect(jobs()[0]).toBe('job 10');
  });

  it('shows no pages for ten jobs or fewer', async () => {
    const recent = Array.from({ length: 10 }, (_, i) => ({ id: i.toString(16).padStart(12, '0'), command: 'x', state: 'passed', ended: now }));
    vi.stubGlobal('fetch', vi.fn(async () => ({ ok: true, json: async () => ({ available: true, running: [], recent }) })));
    const w = mount(MachineTable, { props: { machines: machines() } });
    await w.find('tr[data-machine="mbp"] [data-test="toggle-details"]').trigger('click');
    await flushPromises();
    expect(w.findAll('[data-test="recent-job"]')).toHaveLength(10);
    expect(w.find('[data-test="pages"]').exists()).toBe(false);
  });

  it("says when a Mac can't report its jobs", async () => {
    vi.stubGlobal('fetch', vi.fn(async () => ({ ok: true, json: async () => ({ available: false, running: [], recent: [] }) })));
    const w = mount(MachineTable, { props: { machines: machines() } });
    await w.find('tr[data-machine="spare"] [data-test="toggle-details"]').trigger('click');
    await flushPromises();
    expect(w.find('[data-test="unavailable"]').text()).toContain('offline');
    await w.find('tr[data-machine="mbp"] [data-test="toggle-details"]').trigger('click');
    await flushPromises();
    expect(w.findAll('[data-test="unavailable"]')[0].text()).toContain('too old');
  });

  it('a Mac behind the release has an Update button that asks the relay', async () => {
    const ms = machines();
    Object.assign(ms[0], { version: '0.2.9', latest: '0.2.10', update_waiting: '', update_request: null });
    const w = mount(MachineTable, { props: { machines: ms } });
    const row = w.find('[data-machine="mbp"]');
    expect(row.find('[data-test="update-text"]').text()).toBe('Fleet 0.2.9');
    await row.find('[data-test="update"]').trigger('click');
    await flushPromises();
    const [url, opts] = fetch.mock.calls.at(-1);
    expect(url).toBe('/api/machines/mbp/update');
    expect(opts.method).toBe('POST');
    expect(opts.headers['X-Fleet-Request']).toBe('1');
    expect(w.emitted('changed')).toHaveLength(1);
    expect(w.find('[data-machine="spare"] [data-test="update-line"]').exists()).toBe(false);
  });

  it('a refused update request is shown', async () => {
    fetch.mockImplementation(async () => ({ ok: false, status: 503, json: async () => ({ error: 'the relay has no release to offer' }) }));
    const ms = machines();
    Object.assign(ms[0], { version: '0.2.9', latest: '0.2.10' });
    const w = mount(MachineTable, { props: { machines: ms } });
    await w.find('[data-machine="mbp"] [data-test="update"]').trigger('click');
    await flushPromises();
    expect(w.find('[data-machine="mbp"] [role="alert"]').text()).toBe('the relay has no release to offer');
    expect(w.emitted('changed')).toBeUndefined();
  });

  it('ending sessions for a waiting update asks first, then ends each one', async () => {
    const ms = machines();
    Object.assign(ms[0], { version: '0.2.10', latest: '0.2.11', update_installed: '0.2.11', update_blocked_by: ['sessions'] });
    const w = mount(MachineTable, { props: { machines: ms } });
    const row = w.find('[data-machine="mbp"]');
    expect(row.find('[data-test="update-text"]').text())
      .toBe('Fleet 0.2.11 installed · still running 0.2.10 until its 2 terminal sessions end');
    await row.find('[data-test="end-sessions"] button').trigger('click');
    expect(FakeWS.urls).toHaveLength(0);
    expect(row.text()).toContain('End 2 terminal sessions? What runs in them stops.');
    await row.find('[data-test="confirm-yes"]').trigger('click');
    await new Promise(r => setTimeout(r, 5));
    await flushPromises();
    expect(FakeWS.urls).toEqual([
      expect.stringMatching(/\/mbp\/ws\?session=abc123&action=kill$/),
      expect.stringMatching(/\/mbp\/ws\?session=def456&action=kill$/),
    ]);
    expect(w.emitted('changed')).toHaveLength(1);
  });
});
