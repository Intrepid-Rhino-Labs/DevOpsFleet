import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { flushPromises, mount } from '@vue/test-utils';
import OffloadLimits from './OffloadLimits.vue';
import OffloadSetup from './OffloadSetup.vue';
import { limitsLine } from './offloadLimits.js';

const NONE = { away_min: 0, hours: [], on_power: false, cpu: 0, memory: 0, one_job: false };

describe('OffloadLimits', () => {
  let calls, reply, kept;
  beforeEach(() => {
    calls = [];
    kept = { others: { ...NONE }, mine: { ...NONE } };
    reply = { ok: true, received: false, understood: true };
    vi.stubGlobal('fetch', vi.fn(async (url, opts = {}) => {
      calls.push({ url, method: opts.method || 'GET', body: opts.body && JSON.parse(opts.body) });
      if (opts.method === 'PUT' && reply.ok) kept = JSON.parse(opts.body);
      return { ok: reply.ok, status: 400, json: async () => (reply.ok ? { ...structuredClone(kept), received: reply.received, understood: reply.understood } : { error: 'no' }) };
    }));
  });
  afterEach(() => vi.unstubAllGlobals());
  const open = async () => {
    const w = mount(OffloadLimits, { props: { machine: { id: 'studio', label: 'Studio', mine: true } } });
    await flushPromises();
    return w;
  };

  it('starts with nothing limited, and nothing to save', async () => {
    const w = await open();
    expect(calls[0].url).toBe('/api/machines/studio/limits');
    expect(w.findAll('input:checked')).toHaveLength(0);
    expect(w.find('[data-test="received"]').exists()).toBe(false);
    expect(w.text()).toContain('Only below a share of its CPU');
    expect(w.text()).not.toContain('% CPU');
    expect(w.get('[data-test="save-limits"]').attributes('disabled')).toBeDefined();
    expect(w.text()).toContain("don't stop someone determined");
  });

  it("limits other people's jobs without touching the owner's own", async () => {
    const w = await open();
    const others = w.get('[data-test="limits-others"]');
    await others.get('[data-test="away_min-on"]').setValue(true);
    expect(others.get('[data-test="away_min"]').element.value).toBe('15');
    await others.get('[data-test="away_min"]').setValue(30);
    await others.get('[data-test="cpu-on"]').setValue(true);
    await others.get('[data-test="one_job"]').setValue(true);
    await others.get('[data-test="hours-on"]').setValue(true);
    await others.get('[data-test="day-sun"]').setValue(false);
    expect(others.get('[data-test="window"]').text()).toContain('the next day');
    await w.get('form').trigger('submit');
    await flushPromises();
    expect(calls[1]).toEqual({ url: '/api/machines/studio/limits', method: 'PUT', body: { mine: NONE,
      others: { ...NONE, away_min: 30, cpu: 50, one_job: true, hours: [{ days: ['mon', 'tue', 'wed', 'thu', 'fri', 'sat'], from: '22:00', to: '07:00' }] } } });
    expect(w.get('[role="status"]').text()).toBe('Saved.');
    expect(w.emitted('changed')).toHaveLength(1);
    await others.get('[data-test="away_min-on"]').setValue(false);
    expect(others.find('[data-test="away_min"]').exists()).toBe(false);
  });

  it('says whether the Mac has them yet', async () => {
    kept.others.cpu = 50;
    const w = await open();
    expect(w.get('[data-test="received"]').text()).toContain("doesn't have these limits yet");
    reply.received = true;
    await w.get('[data-test="check-limits"]').trigger('click');
    await flushPromises();
    expect(w.get('[data-test="received"]').text()).toBe('Studio has these limits.');
    reply = { ok: true, received: false, understood: false };
    expect((await open()).get('[data-test="received"]').text()).toContain('latest Fleet');
  });

  it('keeps what was typed when saving fails', async () => {
    const w = await open();
    await w.get('[data-test="limits-mine"] [data-test="on_power"]').setValue(true);
    reply.ok = false;
    await w.get('form').trigger('submit');
    await flushPromises();
    expect(w.get('[role="alert"]').text()).toBe('no');
    expect(w.get('[data-test="limits-mine"] [data-test="on_power"]').element.checked).toBe(true);
  });
});

describe('limits on a link', () => {
  it('says when jobs start', () => {
    expect(limitsLine(null)).toBe('');
    expect(limitsLine(NONE)).toBe('');
    expect(limitsLine({ ...NONE, away_min: 15, cpu: 50 })).toBe('Jobs start only while its owner has been away 15 min, and its CPU is below 50%.');
    expect(limitsLine({ ...NONE, hours: [{ days: ['mon', 'tue', 'wed', 'thu', 'fri'], from: '22:00', to: '07:00' }] }))
      .toBe("Jobs start only while it's 22:00 to 07:00 Mon to Fri there.");
  });

  it('shows them, and which Mac holds it closed', () => {
    const pair = { id: '0123456789abcdef', leader: 'm5', follower: 'big', folders: ['projects'], docker: false, by: 'Ann', created: 1, removed: null,
      forwards: [], connected: true, can: [], allowed: true, limits: { ...NONE, on_power: true }, held_for: 'm5',
      run: { id: 'r', kind: 'setup', state: 'ready', started: 1, ended: 2, why: '', macs: {}, requests: [] } };
    const w = mount(OffloadSetup, { props: { pair, now: 10 } });
    expect(w.get('[data-test="limits-line"]').text()).toBe("Jobs start only while it's on AC power.");
    expect(w.get('[data-test="held"]').text()).toContain('m5 must be online with the latest Fleet and offload');
    const open = mount(OffloadSetup, { props: { pair: { ...pair, held_for: '', limits: null }, now: 10 } });
    expect(open.find('[data-test="held"]').exists() || open.find('[data-test="limits-line"]').exists()).toBe(false);
  });
});
