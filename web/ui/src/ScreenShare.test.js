import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { flushPromises, mount } from '@vue/test-utils';

const instances = [];
vi.mock('@novnc/novnc', () => ({
  default: class FakeRFB {
    constructor(target, url) {
      this.url = url;
      this.listeners = {};
      this.sendCredentials = vi.fn();
      this.disconnect = vi.fn();
      this.sendKey = vi.fn();
      instances.push(this);
    }
    addEventListener(type, fn) { this.listeners[type] = fn; }
    fire(type, detail) { this.listeners[type]?.({ detail }); }
  },
}));

vi.mock('./nav.js', () => ({ navigate: vi.fn() }));
vi.mock('./signins.js', () => ({
  signInOptions: vi.fn(async () => ({ canSave: true, blob: null, reason: '' })),
  useSaved: vi.fn(),
  saveState: vi.fn(async () => ({ passkey: { id: 'pk1' }, saved: {} })),
  saveSignIn: vi.fn(async () => null),
  forgetSaved: vi.fn(),
}));
const { navigate } = await import('./nav.js');
const signins = await import('./signins.js');
const { default: ScreenShare } = await import('./ScreenShare.vue');

describe('ScreenShare', () => {
  beforeEach(() => {
    instances.length = 0;
    vi.stubGlobal('fetch', vi.fn(async () => ({
      ok: true,
      json: async () => [{ id: 'mbp', label: 'MacBook Pro', system: { console_user: 'ada' } }],
    })));
  });
  afterEach(() => vi.unstubAllGlobals());

  async function signInWith(w, { save }) {
    instances[0].fire('credentialsrequired', { types: ['username', 'password'] });
    await flushPromises();
    const panel = w.find('[data-test="credentials"]');
    await panel.find('input[type="text"]').setValue('ada');
    await panel.find('input[type="password"]').setValue('secret');
    if (save) await panel.find('[data-test="save"]').setValue(true);
    await panel.find('[data-test="connect"]').trigger('click');
  }

  it('connects to the machine websocket and asks for macOS credentials', async () => {
    const w = mount(ScreenShare, { props: { machine: 'mbp' } });
    await flushPromises();
    expect(instances[0].url).toBe('ws://localhost:3000/mbp/vnc');
    expect(w.find('[data-test="credentials"]').exists()).toBe(false);
    await signInWith(w, { save: false });
    expect(instances[0].sendCredentials).toHaveBeenCalledWith({ username: 'ada', password: 'secret' });
    expect(w.find('[data-test="state"]').text()).toBe('connecting');
    instances[0].fire('connect');
    await flushPromises();
    expect(w.find('[data-test="save-offer"]').exists()).toBe(false);
  });

  it('offers to save only after the Mac accepts, and saves from the click', async () => {
    signins.saveSignIn.mockClear();
    const w = mount(ScreenShare, { props: { machine: 'mbp' } });
    await flushPromises();
    await signInWith(w, { save: true });
    expect(w.find('[data-test="save-offer"]').exists()).toBe(false);
    instances[0].fire('connect');
    await flushPromises();
    await w.find('[data-test="save-now"]').trigger('click');
    await flushPromises();
    expect(signins.saveSignIn).toHaveBeenCalledWith(expect.anything(), 'mbp', { username: 'ada', password: 'secret' },
      { passkey: { id: 'pk1' }, saved: {} });
    expect(w.find('[data-test="save-note"]').text()).toContain('Sign-in saved');
    expect(w.find('[data-test="save-offer"]').exists()).toBe(false);
  });

  it('keeps Save disabled until it knows whether a passkey exists', async () => {
    let release;
    signins.saveState.mockImplementationOnce(() => new Promise(r => { release = r; }));
    signins.saveSignIn.mockClear();
    const w = mount(ScreenShare, { props: { machine: 'mbp' } });
    await flushPromises();
    await signInWith(w, { save: true });
    instances[0].fire('connect');
    await flushPromises();
    const btn = w.find('[data-test="save-now"]');
    expect(btn.attributes('disabled')).toBeDefined();
    await btn.trigger('click');
    expect(signins.saveSignIn).not.toHaveBeenCalled();
    release({ passkey: null, saved: {} });
    await flushPromises();
    expect(w.find('[data-test="save-now"]').attributes('disabled')).toBeUndefined();
  });

  it('never offers to save credentials the Mac refused', async () => {
    const w = mount(ScreenShare, { props: { machine: 'mbp' } });
    await flushPromises();
    await signInWith(w, { save: true });
    instances[0].fire('securityfailure', { reason: 'Authentication failure' });
    instances[0].fire('connect'); // even if something connected later, the refused creds are gone
    await flushPromises();
    expect(w.find('[data-test="save-offer"]').exists()).toBe(false);
  });

  it('a new passkey that needs a second Touch ID gets a Confirm step', async () => {
    const finish = vi.fn(async () => {});
    signins.saveSignIn.mockImplementationOnce(async () => finish);
    const w = mount(ScreenShare, { props: { machine: 'mbp' } });
    await flushPromises();
    await signInWith(w, { save: true });
    instances[0].fire('connect');
    await flushPromises();
    await w.find('[data-test="save-now"]').trigger('click');
    await flushPromises();
    expect(w.find('[data-test="save-now"]').text()).toBe('Confirm with Touch ID');
    await w.find('[data-test="save-now"]').trigger('click');
    await flushPromises();
    expect(finish).toHaveBeenCalledTimes(1);
    expect(w.find('[data-test="save-note"]').text()).toContain('Sign-in saved');
  });

  it('shows a refusal and lets you reconnect', async () => {
    const w = mount(ScreenShare, { props: { machine: 'mbp' } });
    await flushPromises();
    instances[0].fire('securityfailure', { reason: 'Authentication failure' });
    instances[0].fire('disconnect', { clean: false });
    await w.vm.$nextTick();
    expect(w.text()).toContain('Authentication failure');
    await w.find('button.btn-primary').trigger('click');
    expect(instances).toHaveLength(2);
  });

  it('Disconnect puts the resolution back, closes the share and returns to the dashboard', async () => {
    const order = [];
    fetch.mockImplementation(async (url, opts = {}) => {
      if (String(url).endsWith('/display')) {
        if (opts.method === 'POST') order.push(`restore:${JSON.parse(opts.body).mode}`);
        const changed = opts.method !== 'POST';
        return { ok: true, json: async () => ({ current: 'b', original: 'a', changed, modes: [] }) };
      }
      return { ok: true, json: async () => [] };
    });
    navigate.mockImplementation(url => order.push(`navigate:${url}`));
    const w = mount(ScreenShare, { props: { machine: 'mbp' } });
    await flushPromises();
    instances[0].disconnect.mockImplementation(() => order.push('disconnect'));
    instances[0].fire('connect');
    await flushPromises();
    await w.findAll('button').find(b => b.text() === 'Disconnect').trigger('click');
    await flushPromises();
    expect(order).toEqual(['restore:original', 'disconnect', 'navigate:/']);
  });

  it('a dropped connection stays on the page with Reconnect', async () => {
    navigate.mockClear();
    const w = mount(ScreenShare, { props: { machine: 'mbp' } });
    await flushPromises();
    instances.at(-1).fire('disconnect', { clean: false });
    await w.vm.$nextTick();
    expect(navigate).not.toHaveBeenCalled();
    expect(w.findAll('button').some(b => b.text() === 'Reconnect')).toBe(true);
  });

  it('switches desktops with buttons, sending Control and an arrow to the Mac', async () => {
    const w = mount(ScreenShare, { props: { machine: 'mbp' } });
    await flushPromises();
    expect(w.find('[data-test="desktops"]').exists()).toBe(false);
    instances[0].fire('connect');
    await flushPromises();
    await w.find('[data-test="desktop-right"]').trigger('click');
    expect(instances[0].sendKey.mock.calls).toEqual([
      [0xffe3, 'ControlLeft', true], [0xff53, 'ArrowRight', true], [0xff53, 'ArrowRight', false], [0xffe3, 'ControlLeft', false],
    ]);
    instances[0].sendKey.mockClear();
    await w.find('[data-test="desktop-left"]').trigger('click');
    await w.find('[data-test="mission-control"]').trigger('click');
    const keys = instances[0].sendKey.mock.calls.filter(c => c[2]).map(c => c[1]);
    expect(keys).toEqual(['ControlLeft', 'ArrowLeft', 'ControlLeft', 'ArrowUp']);
  });
});
