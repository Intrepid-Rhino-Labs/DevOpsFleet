import { describe, expect, it, vi } from 'vitest';
import { flushPromises, mount } from '@vue/test-utils';

vi.mock('./api.js', () => ({
  fetchMachines: vi.fn(async () => []),
  fetchEnrollments: vi.fn(async () => []),
  fetchMe: vi.fn(async () => 'octo'),
}));
const state = { person: { id: 'a', name: 'Ada', role: 'admin' } };
const auth = { authState: vi.fn(async () => state) };
vi.mock('./auth.js', () => auth);
vi.mock('./MachineTable.vue', () => ({ default: { template: '<div />' } }));
vi.mock('./OffloadPairs.vue', () => ({ default: { template: '<div />' } }));
vi.mock('./ConnectedTerminals.vue', () => ({ default: { template: '<div />' } }));
vi.mock('./PendingMachines.vue', () => ({ default: { template: '<div />' } }));
vi.mock('./VersionFooter.vue', () => ({ default: { template: '<footer />' } })); // it asks /api/auth/state too

const { default: Dashboard } = await import('./Dashboard.vue');

describe('Dashboard', () => {
  it('links to the join page from the top, so adding a Mac is one click away', async () => {
    const w = mount(Dashboard);
    await flushPromises();
    const a = w.get('[data-test="add-mac"]');
    expect(a.attributes('href')).toBe('/join');
    expect(a.text()).toBe('Add a Mac');
    expect(w.get('[data-test="install"]').attributes('href')).toBe('/join');
    w.unmount();
  });

  it('hides changing the fleet from members, and links everyone to their account', async () => {
    state.person = { id: 'm', name: 'Max', role: 'member' };
    const w = mount(Dashboard);
    await flushPromises();
    expect(w.find('[data-test="add-mac"]').exists()).toBe(false);
    expect(w.find('[data-test="install"]').exists()).toBe(false);
    expect(w.get('[data-test="me"]').attributes('href')).toBe('/people');
    expect(w.get('[data-test="me"]').text()).toContain('Max');
    state.person = { id: 'c', name: 'Cy', role: 'contributor' };
    const c = mount(Dashboard);
    await flushPromises();
    expect(c.find('[data-test="add-mac"]').exists()).toBe(true);
    expect(c.get('[data-test="me"]').text()).toContain('Account'); // adding Macs isn't managing people
    c.unmount();
    state.person = { id: 'a', name: 'Ada', role: 'admin' };
    w.unmount();
  });

  it('on the old relay, which has no /api/auth/state, treats the signed-in user as an admin', async () => {
    auth.authState.mockRejectedValueOnce(Object.assign(new Error('HTTP 404'), { status: 404 }));
    const w = mount(Dashboard);
    await flushPromises();
    expect(w.find('[data-test="add-mac"]').exists()).toBe(true);
    const me = w.get('[data-test="me"]');
    expect(me.element.tagName).toBe('SPAN'); // the old relay has no people page
    expect(me.text()).toBe('octo');
    expect(me.get('img').attributes('src')).toBe('https://github.com/octo.png?size=64');
    w.unmount();
  });

  it('on any other failure of /api/auth/state shows no admin actions', async () => {
    for (const status of [500, 502, undefined]) {
      auth.authState.mockRejectedValueOnce(Object.assign(new Error('boom'), { status }));
      const w = mount(Dashboard);
      await flushPromises();
      expect(w.find('[data-test="add-mac"]').exists()).toBe(false);
      expect(w.find('[data-test="me"]').exists()).toBe(false);
      w.unmount();
    }
  });
});
