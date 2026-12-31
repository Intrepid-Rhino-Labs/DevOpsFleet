import { beforeEach, describe, expect, it, vi } from 'vitest';
import { flushPromises, mount } from '@vue/test-utils';

const api = {
  fetchConnected: vi.fn(), connectRelay: vi.fn(async () => ({})), disconnectRelay: vi.fn(async () => ({})),
  listListKeys: vi.fn(async () => []), makeListKey: vi.fn(), removeListKey: vi.fn(async () => ({})),
};
vi.mock('./connected.js', async original => ({ ...await original(), ...api }));
const { default: ConnectedTerminals } = await import('./ConnectedTerminals.vue');
const { default: ListKeys } = await import('./ListKeys.vue');
HTMLDialogElement.prototype.showModal = function () { this.open = true; };
HTMLDialogElement.prototype.close = function () { this.open = false; };
beforeEach(() => vi.clearAllMocks());

const at = (macs, problem = '') => [{ id: 'c1', host: 'ft.example.com', problem, macs }];

describe('The Macs of a connected Fleet Terminal relay', () => {
  it('link to that relay, and only when they are there', async () => {
    api.fetchConnected.mockResolvedValue(at([{ id: 'studio', label: 'Studio', online: true }, { id: 'air', label: 'Air', online: false }]));
    const w = mount(ConnectedTerminals);
    await flushPromises();
    const link = w.get('[data-mac=studio] a');
    expect(link.attributes()).toMatchObject({ href: 'https://ft.example.com/studio/ft/', rel: 'noopener', target: '_blank' });
    expect(w.find('[data-mac=air] a').exists()).toBe(false);
    expect(w.get('[data-mac=air]').text()).toContain('Offline');
    w.unmount();
  });

  it('say why when that relay gives none', async () => {
    api.fetchConnected.mockResolvedValue(at([], 'it no longer takes this key: make a new one there'));
    const w = mount(ConnectedTerminals);
    await flushPromises();
    expect(w.get('[data-test=problem]').text()).toContain('no longer takes this key');
    w.unmount();
  });

  it('are not offered by a relay that is older', async () => {
    api.fetchConnected.mockRejectedValue(Object.assign(new Error('not found'), { status: 404 }));
    const w = mount(ConnectedTerminals);
    await flushPromises();
    expect(w.find('[data-test=terminal-relays]').exists()).toBe(false);
    w.unmount();
  });

  it('are connected with an address and a key, and a wrong one is told', async () => {
    api.fetchConnected.mockResolvedValue([]);
    const w = mount(ConnectedTerminals, { attachTo: document.body });
    await flushPromises();
    await w.get('[data-test=connect]').trigger('click');
    await w.get('#relay-address').setValue(' ft.example.com ');
    await w.get('#relay-key').setValue('ftlist_x');
    api.connectRelay.mockRejectedValueOnce(new Error("that isn't a key"));
    await w.get('form').trigger('submit');
    await flushPromises();
    expect(w.get('[data-test=wrong]').text()).toBe("That isn't a key.");
    expect(w.get('dialog').element.open).toBe(true);
    await w.get('form').trigger('submit');
    await flushPromises();
    expect(api.connectRelay).toHaveBeenLastCalledWith('ft.example.com', 'ftlist_x');
    expect(w.get('dialog').element.open).toBe(false);
    await w.get('[data-test=connect]').trigger('click');
    expect(w.get('#relay-key').element.value).toBe(''); // the key doesn't stay in the page
    w.unmount();
  });
});

describe('Keys that list Macs', () => {
  it('are shown once, and gone when removed', async () => {
    const w = mount(ListKeys);
    await flushPromises();
    api.makeListKey.mockResolvedValue({ id: 'k1', name: 'My Fleet', key: 'ftlist_secret' });
    api.listListKeys.mockResolvedValue([{ id: 'k1', name: 'My Fleet', at: 1798689968 }]);
    await w.get('#list-key-name').setValue('My Fleet');
    await w.get('[data-test=list-key-form]').trigger('submit');
    await flushPromises();
    expect(w.get('[data-test=key]').text()).toBe('ftlist_secret');
    await w.get('[data-test=copy]').trigger('click');
    await flushPromises();
    expect(w.get('[role=status]').text()).not.toBe('');
    api.listListKeys.mockResolvedValue([]);
    await w.get('[data-test=list-key] .btn-danger').trigger('click');
    await w.get('[data-test=confirm-yes]').trigger('click');
    await flushPromises();
    expect(api.removeListKey).toHaveBeenCalledWith('k1');
    expect(w.text()).not.toContain('ftlist_secret');
    w.unmount();
  });
});
