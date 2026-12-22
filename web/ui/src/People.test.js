import { afterEach, describe, expect, it, vi } from 'vitest';
import { flushPromises, mount } from '@vue/test-utils';

const people = [
  { id: 'o', name: 'Owner', role: 'owner', passkeys: 1 },
  { id: 'a', name: 'Ada', role: 'admin', passkeys: 0, github_login: 'ada' },
  { id: 'm', name: 'Max', role: 'member', passkeys: 2 },
];
let me = people[0];
const auth = {
  authState: vi.fn(async () => ({ passkeys: true, github: true, google: true, email: true, passwords: true, person: me })),
  listPeople: vi.fn(async () => people),
  listKeys: vi.fn(async () => [{ id: 'k1', name: 'laptop', key: 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIfoo' }]),
  invite: vi.fn(async role => ({ link: '/invite#tok', role })),
  listInvites: vi.fn(async () => []),
  setInviteRole: vi.fn(async () => ({})),
  cancelInvite: vi.fn(async () => {}),
  setRole: vi.fn(async () => ({})),
  removePerson: vi.fn(async () => {}),
  addKey: vi.fn(async () => ({})),
  removeKey: vi.fn(async () => ({})),
  addPasskey: vi.fn(async () => ({})),
  signOut: vi.fn(async () => {}),
  setEmail: vi.fn(async () => ({ sent: true })),
  removeEmail: vi.fn(async () => ({})),
  setPassword: vi.fn(async () => ({})),
  removePassword: vi.fn(async () => ({})),
  unlink: vi.fn(async () => ({})),
};
vi.mock('./auth.js', () => auth);
vi.mock('./adminAccess.js', () => ({ getAdminAccess: vi.fn(async () => ({ enabled: false })), allowAddress: vi.fn(), removeAddress: vi.fn(), DURATIONS: [] }));
vi.mock('./nav.js', () => ({ navigate: vi.fn() }));

const { default: People } = await import('./People.vue');

afterEach(() => {
  vi.clearAllMocks();
  me = people[0];
});

describe('People', () => {
  it('links to the install command for whoever may add Macs', async () => {
    for (const [role, shown] of [['owner', true], ['contributor', true], ['member', false]]) {
      me = { id: 'x', name: 'X', role, passkeys: 1 };
      const w = mount(People);
      await flushPromises();
      const a = w.find('[data-test="install"]');
      expect(a.exists()).toBe(shown);
      if (shown) expect(a.attributes('href')).toBe('/join');
      w.unmount();
    }
  });

  it('lets the owner invite, change roles and remove anyone but themself', async () => {
    const w = mount(People);
    await flushPromises();
    const rows = w.findAll('[data-test="person"]');
    expect(rows).toHaveLength(3);
    expect(rows[0].find('[data-test="role"]').exists()).toBe(false);
    expect(rows[0].text()).not.toContain('Remove');
    expect(rows[1].text()).toContain('Remove');
    await rows[2].get('[data-test="role"]').setValue('admin');
    await flushPromises();
    expect(auth.setRole).toHaveBeenCalledWith('m', 'admin');
    await w.get('[data-test="invite-role"]').setValue('admin');
    await w.get('[data-test="invite"]').trigger('click');
    await flushPromises();
    expect(auth.invite).toHaveBeenCalledWith('admin');
    expect(w.get('[data-test="invite-link"]').text()).toBe(`${window.location.origin}/invite#tok`);
  });

  it('lists unused invites, and lets an admin change the role of one or delete it', async () => {
    const none = mount(People);
    await flushPromises();
    expect(none.text()).not.toContain('Unused invites');
    let unused = [{ id: 'i1', role: 'admin', by: 'Owner', expires: 1798330617 }];
    auth.listInvites.mockImplementation(async () => unused);
    me = people[1];
    const w = mount(People);
    await flushPromises();
    expect(w.get('[data-test="unused-invite"]').text()).toContain('Made by Owner');
    expect(w.get('[data-test="unused-role"]').element.value).toBe('admin');
    unused = [{ ...unused[0], role: 'contributor' }];
    await w.get('[data-test="unused-role"]').setValue('contributor');
    await flushPromises();
    expect(auth.setInviteRole).toHaveBeenCalledWith('i1', 'contributor');
    expect(w.get('[data-test="unused-role"]').element.value).toBe('contributor');
    await w.get('[data-test="unused-invite"] .btn-danger').trigger('click');
    expect(auth.cancelInvite).not.toHaveBeenCalled();
    // Someone used it meanwhile: the page says so, and no longer lists it.
    auth.cancelInvite.mockRejectedValueOnce(new Error('this invite has been used or deleted, or has expired'));
    unused = [];
    await w.get('[data-test="confirm-yes"]').trigger('click');
    await flushPromises();
    expect(auth.cancelInvite).toHaveBeenCalledWith('i1');
    expect(w.get('[data-test="error"]').text()).toContain('has been used');
    expect(w.find('[data-test="unused-invite"]').exists()).toBe(false);
    auth.listInvites.mockImplementation(async () => []);
  });

  it('lets an admin remove members and contributors, and not change roles', async () => {
    me = people[1];
    const w = mount(People);
    await flushPromises();
    const rows = w.findAll('[data-test="person"]');
    expect(w.find('[data-test="role"]').exists()).toBe(false);
    expect(rows[1].text()).not.toContain('Remove'); // themself
    expect(rows[2].text()).toContain('Remove');
  });

  it('offers the contributor role, and says no role opens a Mac', async () => {
    const w = mount(People);
    await flushPromises();
    for (const s of ['role', 'invite-role']) {
      expect(w.get(`[data-test="${s}"]`).findAll('option').map(o => o.element.value)).toContain('contributor');
    }
    expect(w.text()).toContain('No role lets anyone use a Mac');
  });

  it('shows a member only their own sign-in and keys', async () => {
    me = people[2];
    const w = mount(People);
    await flushPromises();
    expect(w.find('[data-test="people"]').exists()).toBe(false);
    expect(auth.listPeople).not.toHaveBeenCalled();
    expect(w.get('[data-test="my-role"]').text()).toBe('Member of this fleet');
    expect(w.findAll('[data-test="key"]')).toHaveLength(1);
    await w.get('[data-test="key-text"]').setValue(' ssh-ed25519 AAAA x ');
    await w.get('[data-test="key-form"]').trigger('submit');
    await flushPromises();
    expect(auth.addKey).toHaveBeenCalledWith('', 'ssh-ed25519 AAAA x');
  });

  it('adds an address, which a password then needs', async () => {
    const w = mount(People);
    await flushPromises();
    expect(w.find('[data-test="password-form"]').exists()).toBe(false);
    expect(w.find('[data-test="password-needs-email"]').exists()).toBe(true);
    await w.get('[data-test="email-text"]').setValue(' pat@example.com ');
    await w.get('[data-test="save-email"]').trigger('submit');
    await flushPromises();
    expect(auth.setEmail).toHaveBeenCalledWith('pat@example.com');
    expect(w.find('[data-test="email-sent"]').exists()).toBe(true);
  });

  it('sets a password with the address as its username, and asks for the old one to change it', async () => {
    me = { ...people[0], email: 'o@example.com', email_verified: true };
    let w = mount(People);
    await flushPromises();
    expect(w.get('[data-test="my-email"]').text()).toContain('confirmed');
    const user = w.get('[data-test="password-form"] input[autocomplete="username"]');
    expect(user.element.value).toBe('o@example.com');
    expect(w.find('[data-test="current-password"]').exists()).toBe(false);
    expect(w.get('[data-test="new-password"]').attributes()).toMatchObject({ autocomplete: 'new-password', minlength: '12' });
    await w.get('[data-test="new-password"]').setValue('correct horse battery');
    await w.get('[data-test="password-form"]').trigger('submit');
    await flushPromises();
    expect(auth.setPassword).toHaveBeenCalledWith('', 'correct horse battery');
    expect(w.find('[data-test="password-saved"]').exists()).toBe(true);

    me = { ...me, password: true };
    w = mount(People);
    await flushPromises();
    expect(w.get('[data-test="current-password"]').attributes('autocomplete')).toBe('current-password');
    expect(w.get('[data-test="save-password"]').text()).toBe('Change password');
  });

  it('unlinks Google, and lists how everyone signs in', async () => {
    me = { ...people[0], google: 'o@mail.example' };
    const w = mount(People);
    await flushPromises();
    expect(w.find('[data-test="link-google"]').exists()).toBe(false);
    await w.get('[data-test="my-google"] button').trigger('click');
    await w.get('[data-test="my-google"] [data-test="confirm-yes"]').trigger('click');
    await flushPromises();
    expect(auth.unlink).toHaveBeenCalledWith('google');
    expect(w.findAll('[data-test="ways"]')[1].text()).toBe('0 passkeys · GitHub ada');
  });
});
