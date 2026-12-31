import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { flushPromises, mount } from '@vue/test-utils';
import { readSessions } from './sessions.js';

const api = {
  fetchMachines: vi.fn(), revokeMachine: vi.fn(async () => ({})), findEnrollment: vi.fn(), approveEnrollment: vi.fn(async () => ({})),
  accessApi: { get: vi.fn(), set: vi.fn(async () => ({})), give: vi.fn(async () => ({})) },
};
vi.mock('./api.js', () => api);
let role = 'contributor';
const auth = { authState: vi.fn(async () => ({ person: role && { id: 'me', name: 'Ann', role } })), listPeople: vi.fn(async () => []), listInvites: vi.fn(async () => []), listKeys: vi.fn() };
vi.mock('./auth.js', () => auth);
const nav = { navigate: vi.fn() };
vi.mock('./nav.js', () => nav);
const { default: Terminals } = await import('./Terminals.vue');
const { default: People } = await import('./People.vue');

const studio = { id: 'studio', label: 'Studio', owner: { id: 'me', name: 'Ann' }, mine: true, may: true, online: true, open: true, shared: ['Ben'] };
const mini = { id: 'mini', label: 'Mini', owner: { id: 'b', name: 'Ben' }, mine: false, may: true, online: false, open: false };
let answers, w;
beforeEach(() => {
  role = 'contributor';
  answers = { studio: { sessions: [{ id: 't1', name: '<b>api</b>', place: 'shop', state: 'needs' }, { id: 't2', name: 'web', place: 'web', state: '' }] } };
  vi.stubGlobal('fetch', vi.fn(async url => {
    const a = answers[url.split('/')[1]];
    return a ? { ok: true, status: 200, json: async () => a } : { ok: false, status: 404 };
  }));
  HTMLDialogElement.prototype.showModal = function () { this.open = true; };
  HTMLDialogElement.prototype.close = function () { this.open = false; };
});
afterEach(() => { w?.unmount(); vi.unstubAllGlobals(); vi.clearAllMocks(); delete document.documentElement.dataset.product; });
async function home(macs) {
  api.fetchMachines.mockResolvedValue(macs);
  w = mount(Terminals, { attachTo: document.body });
  await flushPromises();
  return w;
}

describe('the home of a relay for Fleet Terminal', () => {
  it('lists your Macs, what is open on them, and ways in', async () => {
    await home([studio, mini]);
    const mac = w.find('[data-mac="studio"]');
    expect(mac.find('[data-test="open"]').attributes('href')).toBe('/studio/ft/');
    expect(mac.find('[data-test="new"]').attributes('href')).toBe('/studio/ft/#new');
    const [first, second] = mac.findAll('[data-session]');
    expect(first.attributes('href')).toBe('/studio/ft/#tab=t1');
    expect(first.text()).toContain('<b>api</b>');
    expect(first.find('[data-test="state"]').text()).toBe('Needs you');
    expect(second.find('[data-test="state"]').exists()).toBe(false);
    expect(mac.find('[data-test="shared-with"]').text()).toContain('Ben');
    const other = w.find('[data-test="group-shared"] [data-mac="mini"]');
    expect(other.text()).toContain('Offline, from Ben');
    expect(other.find('[data-test="open"]').exists()).toBe(false);
    expect(other.find('[data-test="share"]').exists()).toBe(false);
    expect(w.find('[data-test="rest"]').exists()).toBe(false);
  });

  it('offers an older Fleet Terminal without its sessions', async () => {
    answers = {};
    await home([studio]);
    expect(w.findAll('[data-session]').length).toBe(0);
    expect(w.text()).not.toContain('Nothing is open');
    expect(w.find('[data-test="open"]').exists()).toBe(true);
  });

  it('gives an admin others\' Macs only to remove', async () => {
    role = 'admin';
    await home([{ ...mini, may: false }]);
    const row = w.find('[data-other="mini"]');
    expect(row.findAll('a').length).toBe(0);
    await row.find('button').trigger('click');
    await row.find('[data-test="confirm-yes"]').trigger('click');
    expect(api.revokeMachine).toHaveBeenCalledWith('mini');
  });

  it('lets only those who may add a Mac add one', async () => {
    await home([]);
    expect(w.findAll('[data-test="add"]').length).toBe(1);
    w.unmount();
    role = 'member';
    await home([]);
    expect(w.findAll('[data-test="add"]').length).toBe(0);
  });

  it('sends someone who is signed out to sign in', async () => {
    role = '';
    await home([]);
    expect(nav.navigate).toHaveBeenCalledWith('/signin');
  });

  it('finds a Mac by its code, and adds it', async () => {
    await home([]);
    await w.find('[data-test="add"]').trigger('click');
    expect(w.find('[data-test="find"]').attributes('disabled')).toBeDefined();
    api.findEnrollment.mockRejectedValueOnce(new Error('no Mac is waiting with that code'));
    await w.find('[data-test="code"]').setValue('abc-def');
    await w.find('[data-test="code"]').element.form.dispatchEvent(new Event('submit'));
    await flushPromises();
    expect(w.find('[data-test="error"]').text()).toContain('no Mac is waiting');
    api.findEnrollment.mockResolvedValue({ request: 'r', hostname: 'Studio', model: 'Mac16,9', os: 'macOS 26', mac_user: 'ann', suggested_id: 'studio-2', mine: { id: 'studio', label: 'Old Studio' } });
    for (const online of [false, true]) { // two Macs can have the same name: one that is connected isn't replaced unasked
      w.unmount();
      await home([{ ...studio, online, open: online }]);
      await w.find('[data-test="add"]').trigger('click');
      await w.find('[data-test="code"]').setValue('abc-def');
      w.find('[data-test="code"]').element.form.dispatchEvent(new Event('submit'));
      await flushPromises();
      expect(w.find('[data-test="replace"]').element.checked).toBe(!online);
    }
    w.unmount();
    await home([studio]);
    for (const [again, id] of [[true, 'studio'], [false, 'studio-2']]) {
      if (!w.find('[data-test="code"]').exists()) await w.find('[data-test="add"]').trigger('click');
      await w.find('[data-test="code"]').setValue('abc-def');
      w.find('[data-test="code"]').element.form.dispatchEvent(new Event('submit'));
      await flushPromises();
      expect(w.text()).toContain('Old Studio');
      await w.find('[data-test="replace"]').setValue(again);
      w.find('[data-test="name"]').element.form.dispatchEvent(new Event('submit'));
      await flushPromises();
      expect(api.approveEnrollment).toHaveBeenLastCalledWith('r', { id, label: 'Studio', code: 'abc-def', replace: again });
    }
  });

  it('shares a Mac with people by name, and says what that means', async () => {
    await home([studio]);
    api.accessApi.get.mockResolvedValue({ everyone: [], people: [{ id: 'b', name: 'Ben', may: ['fleet-terminal'] }, { id: 'c', name: 'Cy', may: null }] });
    await w.find('[data-test="share"]').trigger('click');
    await flushPromises();
    expect(w.text()).toContain('full control of your user account');
    expect(w.find('[data-person="b"] input').element.checked).toBe(true);
    expect(w.find('[data-test="save"]').attributes('disabled')).toBeDefined();
    await w.find('[data-person="b"] input').setValue(false);
    await w.find('[data-person="c"] input').setValue(true);
    w.find('[data-test="save"]').element.form.dispatchEvent(new Event('submit'));
    await flushPromises();
    expect(api.accessApi.set).toHaveBeenCalledWith('studio', { everyone: [], people: { c: ['fleet-terminal'] } });
  });
});

it('takes nothing but text from a Mac', () => {
  expect(readSessions({})).toBe(null);
  expect(readSessions({ sessions: [{ id: '../x' }, { id: 5 }, null, { id: 'a', name: {}, place: 1, state: 'constructor' }] })).toEqual([{ id: 'a', name: 'Terminal', place: '', state: '' }]);
});

it("has no SSH keys and no Fleet to install on this relay's people page", async () => {
  document.documentElement.dataset.product = 'terminals';
  role = 'owner';
  w = mount(People);
  await flushPromises();
  expect(auth.listKeys).not.toHaveBeenCalled();
  expect(w.text()).not.toMatch(/SSH|Install Fleet|fleet\b/);
  expect(w.find('[data-test="invite-role"]').element.value).toBe('contributor');
});
