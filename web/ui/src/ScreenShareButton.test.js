import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { mount } from '@vue/test-utils';
import ScreenShareButton from './ScreenShareButton.vue';
import { navigate } from './nav.js';

vi.mock('./nav.js', () => ({ navigate: vi.fn() }));

const MAC = 'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15';
const PHONE = 'Mozilla/5.0 (iPhone; CPU iPhone OS 18_0 like Mac OS X)';

// Renders teleported popovers in place so these tests can query them on the wrapper.
const mountInline = () => mount(ScreenShareButton, { props: { machine: 'mbp' }, global: { stubs: { teleport: true } } });

function setUA(ua) {
  vi.spyOn(navigator, 'userAgent', 'get').mockReturnValue(ua);
}

describe('ScreenShareButton', () => {
  beforeEach(() => {
    vi.useFakeTimers();
    localStorage.clear();
    navigate.mockClear();
  });
  afterEach(() => {
    vi.useRealTimers();
    vi.restoreAllMocks();
  });

  it('opens the native app on a desktop Mac and stays quiet when the page loses focus', async () => {
    setUA(MAC);
    const w = mountInline();
    await w.find('[data-test="screen-share"]').trigger('click');
    expect(navigate).toHaveBeenCalledWith('fleet://screen/mbp');
    window.dispatchEvent(new Event('blur'));
    vi.advanceTimersByTime(2000);
    await w.vm.$nextTick();
    expect(w.find('[data-test="native-fallback"]').exists()).toBe(false);
  });

  it('offers the browser viewer when nothing handled fleet://', async () => {
    setUA(MAC);
    const w = mountInline();
    await w.find('[data-test="screen-share"]').trigger('click');
    vi.advanceTimersByTime(1500);
    await w.vm.$nextTick();
    expect(w.find('[data-test="native-fallback"]').exists()).toBe(true);
    await w.find('[data-test="fallback-web"]').trigger('click');
    expect(navigate).toHaveBeenCalledWith('/mbp/screen');
    expect(localStorage.getItem('fleet.screenShare')).toBe('web');
  });

  it('opens the browser viewer directly on a phone', async () => {
    setUA(PHONE);
    const w = mountInline();
    await w.find('[data-test="screen-share"]').trigger('click');
    expect(navigate).toHaveBeenCalledWith('/mbp/screen');
    expect(navigate).not.toHaveBeenCalledWith('fleet://screen/mbp');
  });

  it('remembers a choice made from the menu', async () => {
    setUA(PHONE);
    const w = mountInline();
    await w.find('[data-test="screen-menu"]').trigger('click');
    await w.find('[data-test="pick-native"]').trigger('click');
    expect(navigate).toHaveBeenCalledWith('fleet://screen/mbp');
    expect(localStorage.getItem('fleet.screenShare')).toBe('native');
    const again = mountInline();
    await again.find('[data-test="screen-share"]').trigger('click');
    expect(navigate).toHaveBeenCalledTimes(2);
  });
});

describe('ScreenShareButton menu placement', () => {
  afterEach(() => { document.body.innerHTML = ''; });

  it('renders the menu in <body>, outside any clipping container, and closes on Escape and outside clicks', async () => {
    const host = document.createElement('div');
    host.style.overflow = 'auto';
    document.body.append(host);
    const w = mount(ScreenShareButton, { props: { machine: 'mbp' }, attachTo: host });
    await w.find('[data-test="screen-menu"]').trigger('click');
    const menu = document.querySelector('[role="menu"]');
    expect(menu).not.toBeNull();
    expect(host.contains(menu)).toBe(false);
    expect(menu.style.position).toBe('fixed');

    document.dispatchEvent(new KeyboardEvent('keydown', { key: 'Escape' }));
    await w.vm.$nextTick();
    expect(document.querySelector('[role="menu"]')).toBeNull();

    await w.find('[data-test="screen-menu"]').trigger('click');
    document.body.dispatchEvent(new MouseEvent('mousedown', { bubbles: true }));
    await w.vm.$nextTick();
    expect(document.querySelector('[role="menu"]')).toBeNull();
    w.unmount();
  });
});
