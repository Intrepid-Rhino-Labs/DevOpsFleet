import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { flushPromises, mount } from '@vue/test-utils';
import PendingMachines from './PendingMachines.vue';
import MachineMenu from './MachineMenu.vue';

const E = { request: 'r'.repeat(22), pairing_code: 'K7M-3QX', hostname: 'Mac Studio', model: 'Mac14,13', arch: 'arm64',
  os: 'macOS 26.1', mac_user: 'ada', ip: '198.51.100.7', fingerprint: 'SHA256:abcdefghijklmnopqrstuvwxyz', age: 75,
  suggested_id: 'mac-studio' };

describe('PendingMachines', () => {
  let calls;
  beforeEach(() => {
    calls = [];
    vi.stubGlobal('fetch', vi.fn(async (url, opts) => { calls.push({ url, ...opts }); return { ok: true, json: async () => ({}) }; }));
  });
  afterEach(() => vi.unstubAllGlobals());

  it('warns when a Mac will run containers', () => {
    const w = mount(PendingMachines, { props: { enrollments: [E, { ...E, request: 'q'.repeat(22), mode: 'container' }], machines: [] } });
    const rows = w.findAll('[data-test="pending-row"]');
    expect(rows[0].find('[data-test="mode"]').exists()).toBe(false);
    expect(rows[1].find('[data-test="mode"]').text()).toContain('containers only');
    expect(rows[1].find('[data-test="mode"]').text()).toContain('can read everything');
  });

  it('shows the pairing code and details, and approves with the edited id and name', async () => {
    const w = mount(PendingMachines, { props: { enrollments: [E], machines: [] } });
    expect(w.find('[data-test="code"]').text()).toBe('K7M-3QX');
    expect(w.text()).toContain('from 198.51.100.7');
    expect(w.find('[data-test="id"]').element.value).toBe('mac-studio');
    await w.find('[data-test="id"]').setValue('studio');
    await w.find('[data-test="label"]').setValue('Studio');
    expect(w.find('[data-test="approve"]').attributes('disabled')).toBeDefined(); // code not typed yet
    await w.find('[data-test="typed-code"]').setValue('k7m-3qx');
    await w.find('[data-test="approve"]').trigger('click');
    await flushPromises();
    expect(calls[0].url).toBe(`/api/enrollments/${E.request}/approve`);
    expect(calls[0].headers['X-Fleet-Request']).toBe('1');
    expect(JSON.parse(calls[0].body)).toEqual({ id: 'studio', label: 'Studio', code: 'k7m-3qx', replace: false });
    expect(w.emitted('changed')).toHaveLength(1);
  });

  it('needs Replace ticked to reuse an existing id', async () => {
    const w = mount(PendingMachines, { props: { enrollments: [E], machines: [{ id: 'mbp', label: 'MacBook Pro' }] } });
    await w.find('[data-test="id"]').setValue('mbp');
    await w.find('[data-test="typed-code"]').setValue('K7M3QX');
    expect(w.find('[data-test="approve"]').attributes('disabled')).toBeDefined();
    expect(w.text()).toContain('Replace MacBook Pro');
    await w.find('[data-test="replace"]').setValue(true);
    await w.find('[data-test="approve"]').trigger('click');
    await flushPromises();
    expect(JSON.parse(calls[0].body).replace).toBe(true);
  });

  it('shows the server error and keeps the form', async () => {
    fetch.mockImplementationOnce(async () => ({ ok: false, status: 409, json: async () => ({ error: 'studio already exists' }) }));
    const w = mount(PendingMachines, { props: { enrollments: [E], machines: [] } });
    await w.find('[data-test="typed-code"]').setValue('K7M-3QX');
    await w.find('[data-test="approve"]').trigger('click');
    await flushPromises();
    expect(w.find('[role="alert"]').text()).toBe('studio already exists');
    expect(w.emitted('changed')).toBeUndefined();
  });

  it('rejects after confirmation', async () => {
    const w = mount(PendingMachines, { props: { enrollments: [E], machines: [] } });
    await w.find('button.btn-danger').trigger('click');
    expect(calls).toHaveLength(0);
    await w.find('[data-test="confirm-yes"]').trigger('click');
    await flushPromises();
    expect(calls[0].url).toBe(`/api/enrollments/${E.request}/reject`);
  });
});

describe('MachineMenu', () => {
  afterEach(() => { vi.unstubAllGlobals(); document.body.innerHTML = ''; });

  it('removes a machine after confirmation, from a menu outside the table', async () => {
    const calls = [];
    vi.stubGlobal('fetch', vi.fn(async (url, opts) => { calls.push({ url, ...opts }); return { ok: true, json: async () => ({}) }; }));
    const w = mount(MachineMenu, { props: { machine: { id: 'studio', label: 'Studio' } }, attachTo: document.body });
    await w.find('[data-test="machine-menu"]').trigger('click');
    const menu = document.querySelector('[role="menu"]');
    expect(menu.textContent).toContain('Removing Studio ends its tunnel now');
    menu.querySelector('button.btn-danger').click();
    await flushPromises();
    expect(calls).toHaveLength(0);
    document.querySelector('[data-test="confirm-yes"]').click();
    await flushPromises();
    expect(calls[0].url).toBe('/api/machines/studio/revoke');
    expect(calls[0].headers['X-Fleet-Request']).toBe('1');
    expect(w.emitted('changed')).toHaveLength(1);
    w.unmount();
  });
});
