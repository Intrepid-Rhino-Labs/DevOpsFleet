import { afterEach, beforeAll, describe, expect, it, vi } from 'vitest';
import { flushPromises, mount } from '@vue/test-utils';

const info = {
  enabled: true, port: 2200, you: '153.66.141.208', you_allowed: false,
  entries: [
    { ip: '146.168.192.171', label: 'set at install', by: 'install', at: '2026-12-22T12:00:00Z', host: true },
    { ip: '198.51.100.9', label: 'office', by: 'Juddson', at: '2026-12-22T12:00:00Z', expires: '2026-12-22T18:00:00Z', host: false },
  ],
  macs: [{ id: 'big', label: 'BIG', ip: '146.168.192.171' }],
};
const api = {
  getAdminAccess: vi.fn(async () => info),
  allowAddress: vi.fn(async () => ({})),
  removeAddress: vi.fn(async () => {}),
};
vi.mock('./adminAccess.js', async () => ({ ...(await vi.importActual('./adminAccess.js')), ...api }));
const { default: AdminAccess } = await import('./AdminAccess.vue');

beforeAll(() => {
  // jsdom has no modal dialogs.
  HTMLDialogElement.prototype.showModal = function () { this.setAttribute('open', ''); };
  HTMLDialogElement.prototype.close = function () { this.removeAttribute('open'); };
});
afterEach(() => vi.clearAllMocks());

describe('AdminAccess', () => {
  it('shows your address, and who may reach the admin login', async () => {
    const w = mount(AdminAccess);
    await flushPromises();
    expect(w.find('[data-test="you"]').text()).toContain("153.66.141.208 isn't allowed");
    const rows = w.findAll('[data-test="entry"]');
    expect(rows.map(r => r.text().includes('Set on the server'))).toEqual([true, false]);
    expect(rows[1].text()).toContain('Allowed by Juddson');
    // Only the web app's own entries can be removed here.
    expect(rows[0].find('button').exists()).toBe(false);
    expect(rows[1].find('button').exists()).toBe(true);
  });

  it('shows nothing when the relay does not manage its firewall', async () => {
    api.getAdminAccess.mockResolvedValueOnce({ enabled: false, you: '1.2.3.4' });
    const w = mount(AdminAccess);
    await flushPromises();
    expect(w.find('[data-test="admin-access"]').exists()).toBe(false);
  });

  it('allows your own address for an hour by default, with a passkey', async () => {
    const w = mount(AdminAccess, { attachTo: document.body });
    await flushPromises();
    await w.find('[data-test="allow"]').trigger('click');
    expect(w.find('dialog').attributes('open')).toBeDefined();
    expect(w.find('[data-test="for-1h"]').element.checked).toBe(true);
    await w.find('[data-test="label"]').setValue('café');
    await w.find('form').trigger('submit');
    await flushPromises();
    expect(api.allowAddress).toHaveBeenCalledWith({ ip: '153.66.141.208', label: 'café', duration: '1h' });
    expect(w.find('dialog').attributes('open')).toBeUndefined();
    expect(api.getAdminAccess).toHaveBeenCalledTimes(2);
    w.unmount();
  });

  it("allows a Mac's address, or a typed one, for longer", async () => {
    const w = mount(AdminAccess, { attachTo: document.body });
    await flushPromises();
    await w.find('[data-test="allow"]').trigger('click');
    await w.find('input[value="big"]').setValue(true);
    await w.find('[data-test="for-always"]').setValue(true);
    await w.find('form').trigger('submit');
    await flushPromises();
    expect(api.allowAddress).toHaveBeenLastCalledWith({ ip: '146.168.192.171', label: 'BIG', duration: 'always' });

    await w.find('[data-test="allow"]').trigger('click');
    await w.find('input[value="other"]').setValue(true);
    await w.find('[data-test="typed"]').setValue(' 203.0.113.7 ');
    await w.find('[data-test="for-24h"]').setValue(true);
    await w.find('form').trigger('submit');
    await flushPromises();
    expect(api.allowAddress).toHaveBeenLastCalledWith({ ip: '203.0.113.7', label: '', duration: '24h' });
    w.unmount();
  });

  it('keeps the dialog open and says why when the passkey step fails', async () => {
    api.allowAddress.mockRejectedValueOnce(Object.assign(new Error('x'), { name: 'NotAllowedError' }));
    const w = mount(AdminAccess, { attachTo: document.body });
    await flushPromises();
    await w.find('[data-test="allow"]').trigger('click');
    await w.find('form').trigger('submit');
    await flushPromises();
    expect(w.find('dialog').attributes('open')).toBeDefined();
    expect(w.find('[data-test="dialog-error"]').text()).toBe('The passkey request was cancelled.');
    w.unmount();
  });

  it('removes an address after a second tap', async () => {
    const w = mount(AdminAccess);
    await flushPromises();
    const row = w.findAll('[data-test="entry"]')[1];
    await row.find('button').trigger('click');
    await row.find('[data-test="confirm-yes"]').trigger('click');
    await flushPromises();
    expect(api.removeAddress).toHaveBeenCalledWith('198.51.100.9');
  });
});
