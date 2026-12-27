import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { flushPromises, mount } from '@vue/test-utils';

const auth = {
  authState: vi.fn(async () => ({ setup: false, github: true, google: true, passkeys: true, email: true, passwords: true, person: null })),
  passwordSignIn: vi.fn(async () => ({})),
  emailLink: vi.fn(async () => ({ sent: true })),
  useEmailLink: vi.fn(async () => ({ kind: 'signin' })),
  claimSetup: vi.fn(async (code, name) => ({ id: 'o', name, role: 'owner' })),
  acceptInvite: vi.fn(async (token, name) => ({ id: 'm', name, role: 'member' })),
  passkeySignIn: vi.fn(async () => ({})),
  passkeyUsed: vi.fn(() => false),
  addPasskey: vi.fn(async () => ({})),
  nextPath: () => '/',
};
vi.mock('./auth.js', () => auth);
const nav = { navigate: vi.fn() };
vi.mock('./nav.js', () => nav);

const { default: SignIn } = await import('./SignIn.vue');

beforeEach(() => {
  vi.stubGlobal('PublicKeyCredential', class {});
  vi.spyOn(document, 'hasFocus').mockReturnValue(true);
  window.history.replaceState(null, '', '/signin');
});
afterEach(() => {
  vi.unstubAllGlobals();
  vi.clearAllMocks();
});

describe('SignIn', () => {
  it('offers the ways this relay signs people in', async () => {
    const w = mount(SignIn);
    await flushPromises();
    expect(w.find('[data-test="passkey"]').exists()).toBe(true);
    expect(w.get('[data-test="github"]').attributes('href')).toBe('/auth/github/start');
    await w.get('[data-test="passkey"]').trigger('click');
    await flushPromises();
    expect(nav.navigate).toHaveBeenCalledWith('/');
  });

  it('shows only the passkey until other methods are asked for', async () => {
    const w = mount(SignIn, { attachTo: document.body });
    await flushPromises();
    const link = w.get('[data-test="other-methods"]');
    expect(link.attributes('aria-expanded')).toBe('false');
    for (const t of ['password-form', 'google', 'github']) expect(w.get(`[data-test="${t}"]`).isVisible()).toBe(false);
    await link.trigger('click');
    expect(link.attributes('aria-expanded')).toBe('true');
    for (const t of ['password-form', 'google', 'github']) expect(w.get(`[data-test="${t}"]`).isVisible()).toBe(true);
    w.unmount();
  });

  it('shows the other methods straight away where passkeys cannot work', async () => {
    vi.stubGlobal('PublicKeyCredential', undefined);
    const w = mount(SignIn, { attachTo: document.body });
    await flushPromises();
    expect(w.find('[data-test="passkey"]').exists()).toBe(false);
    expect(w.find('[data-test="other-methods"]').exists()).toBe(false);
    expect(w.get('[data-test="password-form"]').isVisible()).toBe(true);
    w.unmount();
  });

  it('has no other methods link when there are none', async () => {
    auth.authState.mockResolvedValueOnce({ setup: false, passkeys: true, person: null });
    const w = mount(SignIn);
    await flushPromises();
    expect(w.find('[data-test="other-methods"]').exists()).toBe(false);
  });

  it('asks for the passkey by itself only where one was used before', async () => {
    mount(SignIn);
    await flushPromises();
    expect(auth.passkeySignIn).not.toHaveBeenCalled();
    auth.passkeyUsed.mockReturnValueOnce(true);
    mount(SignIn);
    await flushPromises();
    expect(auth.passkeySignIn).toHaveBeenCalledTimes(1);
    expect(nav.navigate).toHaveBeenCalledWith('/');
  });

  it.each(['?signedout=1', '?signin=GitHub+said+no'])('does not ask by itself at /signin%s', async q => {
    window.history.replaceState(null, '', `/signin${q}`);
    auth.passkeyUsed.mockReturnValue(true);
    const w = mount(SignIn);
    await flushPromises();
    auth.passkeyUsed.mockReturnValue(false);
    expect(auth.passkeySignIn).not.toHaveBeenCalled();
    expect(w.get('[data-test="other-methods"]').attributes('aria-expanded')).toBe(String(q.includes('signin=')));
  });

  it('waits for the page to have focus, and stops waiting once it is gone', async () => {
    document.hasFocus.mockReturnValue(false);
    auth.passkeyUsed.mockReturnValueOnce(true).mockReturnValueOnce(true);
    const gone = mount(SignIn);
    await flushPromises();
    gone.unmount();
    mount(SignIn);
    await flushPromises();
    expect(auth.passkeySignIn).not.toHaveBeenCalled();
    window.dispatchEvent(new Event('focus'));
    window.dispatchEvent(new Event('focus'));
    await flushPromises();
    expect(auth.passkeySignIn).toHaveBeenCalledTimes(1);
  });

  it('says nothing when its own prompt is dismissed, but does when the relay turns the passkey down', async () => {
    auth.passkeyUsed.mockReturnValueOnce(true).mockReturnValueOnce(true);
    auth.passkeySignIn.mockRejectedValueOnce(Object.assign(new Error('x'), { name: 'NotAllowedError' }));
    let w = mount(SignIn);
    await flushPromises();
    expect(w.find('[data-test="error"]').exists()).toBe(false);
    expect(w.get('[data-test="passkey"]').attributes('disabled')).toBeUndefined();
    auth.passkeySignIn.mockRejectedValueOnce(new Error('unknown passkey'));
    w = mount(SignIn);
    await flushPromises();
    expect(w.get('[data-test="error"]').text()).toBe('unknown passkey');
  });

  it('drops its own prompt when the button is pressed', async () => {
    auth.passkeyUsed.mockReturnValueOnce(true);
    let own;
    auth.passkeySignIn.mockImplementationOnce(signal => new Promise((_, no) => {
      own = signal;
      signal.addEventListener('abort', () => no(signal.reason));
    }));
    const w = mount(SignIn);
    await flushPromises();
    await w.get('[data-test="passkey"]').trigger('click');
    await flushPromises();
    expect(own.aborted).toBe(true);
    expect(auth.passkeySignIn).toHaveBeenCalledTimes(2);
    expect(nav.navigate).toHaveBeenCalledTimes(1);
    expect(w.find('[data-test="error"]').exists()).toBe(false);
  });

  it('points to setup when the fleet has no owner yet', async () => {
    auth.authState.mockResolvedValueOnce({ setup: true, github: false, passkeys: true, person: null });
    const w = mount(SignIn);
    await flushPromises();
    expect(w.find('[data-test="needs-setup"]').exists()).toBe(true);
    expect(w.find('[data-test="github"]').exists()).toBe(false);
  });

  it('says why a passkey sign-in failed', async () => {
    auth.passkeySignIn.mockRejectedValueOnce(Object.assign(new Error('x'), { name: 'NotAllowedError' }));
    const w = mount(SignIn);
    await flushPromises();
    await w.get('[data-test="passkey"]').trigger('click');
    await flushPromises();
    expect(w.get('[data-test="error"]').text()).toBe('The passkey request was cancelled.');
    expect(nav.navigate).not.toHaveBeenCalled();
  });

  it('makes the owner with the setup code, then offers a passkey', async () => {
    const w = mount(SignIn, { props: { mode: 'setup' } });
    await flushPromises();
    await w.get('[data-test="code"]').setValue(' abc ');
    await w.get('[data-test="name"]').setValue('Pat');
    await w.get('form').trigger('submit');
    await flushPromises();
    expect(auth.claimSetup).toHaveBeenCalledWith('abc', 'Pat');
    expect(w.get('[data-test="joined"]').text()).toContain('Welcome, Pat');
    await w.get('[data-test="add-passkey"]').trigger('click');
    await flushPromises();
    expect(w.find('[data-test="passkey-added"]').exists()).toBe(true);
  });

  it('shows the relay error text with hidden characters made visible', async () => {
    auth.claimSetup.mockRejectedValueOnce(new Error('bad\u202ecode'));
    const w = mount(SignIn, { props: { mode: 'setup' } });
    await flushPromises();
    await w.get('[data-test="code"]').setValue('x');
    await w.get('[data-test="name"]').setValue('Pat');
    await w.get('form').trigger('submit');
    await flushPromises();
    expect(w.get('[data-test="error"]').text()).toContain('⟨U+202E⟩');
  });

  it('signs in with an address and password, with the fields password managers fill', async () => {
    const w = mount(SignIn);
    await flushPromises();
    expect(w.get('[data-test="email"]').attributes()).toMatchObject({ type: 'email', autocomplete: 'username', spellcheck: 'false' });
    expect(w.get('[data-test="password"]').attributes()).toMatchObject({ type: 'password', autocomplete: 'current-password' });
    await w.get('[data-test="show-password"]').trigger('click');
    expect(w.get('[data-test="password"]').attributes('type')).toBe('text');
    await w.get('[data-test="email"]').setValue(' pat@example.com ');
    await w.get('[data-test="password"]').setValue('correct horse battery');
    await w.get('[data-test="password-form"]').trigger('submit');
    await flushPromises();
    expect(auth.passwordSignIn).toHaveBeenCalledWith('pat@example.com', 'correct horse battery');
    expect(nav.navigate).toHaveBeenCalledWith('/');
    expect(w.get('[data-test="google"]').attributes('href')).toBe('/auth/google/start');
  });

  it('emails a sign-in link to the address given, and only offers it where the relay can send mail', async () => {
    let w = mount(SignIn);
    await flushPromises();
    await w.get('[data-test="email"]').setValue('pat@example.com');
    await w.get('[data-test="send-link"]').trigger('click');
    await flushPromises();
    expect(auth.emailLink).toHaveBeenCalledWith('pat@example.com');
    expect(w.find('[data-test="link-sent"]').exists()).toBe(true);
    auth.authState.mockResolvedValueOnce({ setup: false, passkeys: true, email: false, passwords: true, person: null });
    w = mount(SignIn);
    await flushPromises();
    expect(w.find('[data-test="send-link"]').exists()).toBe(false);
  });

  it('uses the link an email opened, once, and takes its token out of the address bar', async () => {
    window.history.replaceState(null, '', '/signin/email#tok123');
    mount(SignIn, { props: { mode: 'email' } });
    await flushPromises();
    expect(auth.useEmailLink).toHaveBeenCalledWith('tok123');
    expect(window.location.hash).toBe('');
    expect(nav.navigate).toHaveBeenCalledWith('/');
  });

  it('says an address is confirmed, and signs no one in, for a confirming link', async () => {
    auth.useEmailLink.mockResolvedValueOnce({ kind: 'verify' });
    window.history.replaceState(null, '', '/signin/email#tok456');
    const w = mount(SignIn, { props: { mode: 'email' } });
    await flushPromises();
    expect(w.find('[data-test="confirmed"]').exists()).toBe(true);
    expect(nav.navigate).not.toHaveBeenCalled();
  });
});
