import { afterEach, describe, expect, it, vi } from 'vitest';
import { flushPromises, mount } from '@vue/test-utils';
import UpdateAll from './UpdateAll.vue';

const mac = (id, extra = {}) => ({ id, label: id.toUpperCase(), online: true, version: '0.2.19', latest: '0.2.20',
  update_waiting: '', update_request: null, sessions: [], ...extra });

describe('UpdateAll', () => {
  afterEach(() => vi.unstubAllGlobals());

  it('is hidden when every Mac is current, offline or already updating', () => {
    const ms = [mac('a', { version: '0.2.20' }), mac('b', { online: false }), mac('c', { update_request: { version: '0.2.20' } })];
    expect(mount(UpdateAll, { props: { machines: ms } }).find('[data-test="update-all"]').exists()).toBe(false);
  });

  it('asks every Mac behind the release to update, once each', async () => {
    const calls = [];
    vi.stubGlobal('fetch', vi.fn(async url => { calls.push(url); return { ok: true, json: async () => ({}) }; }));
    const ms = [mac('a'), mac('b'), mac('c', { version: '0.2.20' }), mac('d', { online: false })];
    const w = mount(UpdateAll, { props: { machines: ms } });
    expect(w.find('[data-test="update-all-button"]').text()).toBe('Update all 2 Macs to 0.2.20');
    await w.find('[data-test="update-all-button"]').trigger('click');
    await flushPromises();
    expect(calls.sort()).toEqual(['/api/machines/a/update', '/api/machines/b/update']);
    expect(w.emitted('changed')).toHaveLength(1);
  });

  it('says which Macs it could not ask, and still asks the rest', async () => {
    vi.stubGlobal('fetch', vi.fn(async url => (url.includes('/b/')
      ? { ok: false, status: 403, json: async () => ({ error: 'admins only' }) }
      : { ok: true, json: async () => ({}) })));
    const w = mount(UpdateAll, { props: { machines: [mac('a'), mac('b')] } });
    await w.find('[data-test="update-all-button"]').trigger('click');
    await flushPromises();
    expect(fetch).toHaveBeenCalledTimes(2);
    expect(w.find('[role="alert"]').text()).toBe('Not asked to update: B: admins only');
  });

  it('names one Mac as one', () => {
    expect(mount(UpdateAll, { props: { machines: [mac('a')] } }).find('[data-test="update-all-button"]').text())
      .toBe('Update 1 Mac to 0.2.20');
  });
});
