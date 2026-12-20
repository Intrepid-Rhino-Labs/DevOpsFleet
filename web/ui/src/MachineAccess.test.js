import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { flushPromises, mount } from '@vue/test-utils';
import MachineAccess from './MachineAccess.vue';

const access = () => ({ everyone: ['screen'], people: [{ id: 'm', name: 'Max', may: null }, { id: 'b', name: 'Bo', may: [] }] });

describe('MachineAccess', () => {
  let calls;
  let reply;
  beforeEach(() => {
    calls = [];
    reply = { ok: true, body: access() };
    vi.stubGlobal('fetch', vi.fn(async (url, opts = {}) => {
      calls.push({ url, method: opts.method || 'GET', header: opts.headers?.['X-Fleet-Request'], body: opts.body && JSON.parse(opts.body) });
      const r = opts.method === 'PUT' && reply.ok ? { everyone: calls.at(-1).body.everyone,
        people: access().people.map(p => ({ ...p, may: calls.at(-1).body.people[p.id] ?? null })) } : reply.body;
      return { ok: reply.ok, status: reply.ok ? 200 : 403, json: async () => r };
    }));
  });
  afterEach(() => vi.unstubAllGlobals());

  const open = async () => {
    const w = mount(MachineAccess, { props: { machine: { id: 'studio', label: 'Studio', mine: true } } });
    await flushPromises();
    return w;
  };
  const row = (w, n) => w.findAll('[data-test="access-row"]')[n];
  const ticks = r => ['terminal', 'screen', 'offload'].map(u => r.get(`[data-test="use-${u}"]`).element.checked);

  it('shows what everyone may do, who differs, and that Terminal and Offload are full control', async () => {
    const w = await open();
    expect(calls[0].url).toBe('/api/machines/studio/access');
    expect(ticks(row(w, 0))).toEqual([false, true, false]);
    expect(ticks(row(w, 1))).toEqual([false, true, false]); // Max has everyone's
    expect(row(w, 1).text()).toContain('as everyone');
    expect(ticks(row(w, 2))).toEqual([false, false, false]); // Bo is blocked
    expect(w.text()).toContain('full control');
    expect(w.get('[data-test="save-access"]').attributes('disabled')).toBeDefined();
  });

  it('saves only when asked, and only the people with a setting of their own', async () => {
    const w = await open();
    await row(w, 1).get('[data-test="use-terminal"]').setValue(true);
    expect(calls).toHaveLength(1);
    await row(w, 0).get('[data-test="use-screen"]').setValue(false);
    expect(ticks(row(w, 1))).toEqual([true, true, false]); // Max's own setting stays
    await w.get('form').trigger('submit');
    await flushPromises();
    expect(calls[1]).toEqual({ url: '/api/machines/studio/access', method: 'PUT', header: '1',
      body: { everyone: [], people: { m: ['terminal', 'screen'], b: [] } } });
    expect(w.get('[role="status"]').text()).toBe('Saved.');
    expect(w.emitted('changed')).toHaveLength(1);
    await row(w, 2).get('[data-test="as-everyone"]').trigger('click');
    await w.get('form').trigger('submit');
    await flushPromises();
    expect(calls[2].body.people).toEqual({ m: ['terminal', 'screen'] });
  });

  it('gives the Mac away only after saying what that does', async () => {
    const w = await open();
    expect(w.get('[data-test="give"]').text()).not.toContain('Give it away');
    await w.get('[data-test="give-to"]').setValue('m');
    await w.get('[data-test="give"] .btn-danger').trigger('click');
    expect(w.get('[data-test="give"]').text()).toContain("Max will own it, and only they can give it back. Everyone's access ends, yours too.");
    expect(calls).toHaveLength(1);
    await w.get('[data-test="confirm-yes"]').trigger('click');
    await flushPromises();
    expect(calls[1]).toEqual({ url: '/api/machines/studio/owner', method: 'POST', header: '1', body: { to: 'm' } });
    expect(w.emitted('changed')).toHaveLength(1);
  });

  it('keeps the choices when saving fails', async () => {
    const w = await open();
    await row(w, 0).get('[data-test="use-terminal"]').setValue(true);
    reply = { ok: false, body: { error: "only this Mac's owner can do that" } };
    await w.get('form').trigger('submit');
    await flushPromises();
    expect(w.get('[role="alert"]').text()).toBe("only this Mac's owner can do that");
    expect(ticks(row(w, 0))).toEqual([true, true, false]);
    expect(w.emitted('changed')).toBeUndefined();
  });
});
