// The screen viewer on a touch screen: gestures, zoom and the keyboard.
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { flushPromises, mount } from '@vue/test-utils';
import { KEYSYM } from './screenTouch.js';

const instances = [];
vi.mock('@novnc/novnc', () => ({
  default: class FakeRFB {
    constructor(target, url) {
      this.url = url;
      this.listeners = {};
      this.sendKey = vi.fn();
      this.disconnect = vi.fn();
      this.focusOnClick = true;
      this.canvas = document.createElement('canvas');
      target.append(this.canvas);
      instances.push(this);
    }
    addEventListener(type, fn) { this.listeners[type] = fn; }
    fire(type, detail) { this.listeners[type]?.({ detail }); }
  },
}));
vi.mock('./nav.js', () => ({ navigate: vi.fn() }));

window.matchMedia = q => ({ matches: q.includes('coarse'), addEventListener() {}, removeEventListener() {} });
const { default: ScreenShare } = await import('./ScreenShare.vue');

async function connected() {
  const w = mount(ScreenShare, { props: { machine: 'mbp' }, attachTo: document.body });
  await flushPromises();
  instances.at(-1).fire('connect');
  await flushPromises();
  return { w, rfb: instances.at(-1) };
}

const touch = (el, type, touches) => {
  const e = new Event(type, { bubbles: true, cancelable: true });
  e.changedTouches = touches.map(([identifier, clientX, clientY]) => ({ identifier, clientX, clientY }));
  el.dispatchEvent(e);
};

describe('ScreenShare on a touch screen', () => {
  beforeEach(() => {
    instances.length = 0;
    vi.stubGlobal('fetch', vi.fn(async () => ({ ok: true, json: async () => [{ id: 'mbp', label: 'MacBook Pro' }] })));
  });
  afterEach(() => { vi.unstubAllGlobals(); document.body.innerHTML = ''; });

  it("keeps taps from taking focus, and turns them into noVNC's mouse events", async () => {
    const { rfb } = await connected();
    expect(rfb.focusOnClick).toBe(false);
    const seen = [];
    rfb.canvas.addEventListener('mousedown', e => seen.push(['down', e.clientX, e.clientY]));
    touch(rfb.canvas, 'touchstart', [[1, 40, 50]]);
    touch(rfb.canvas, 'touchend', [[1, 40, 50]]);
    expect(seen).toEqual([['down', 40, 50]]);
  });

  it('zooms by pinching, up to 4×, and Fit goes back to the whole screen', async () => {
    const { w, rfb } = await connected();
    expect(w.find('[data-test="fit"]').exists()).toBe(false);
    touch(rfb.canvas, 'touchstart', [[1, 100, 100], [2, 200, 100]]);
    touch(rfb.canvas, 'touchmove', [[1, 50, 100], [2, 250, 100]]);
    touch(rfb.canvas, 'touchend', [[1, 50, 100], [2, 250, 100]]);
    await flushPromises();
    expect(w.vm.zoom).toBeCloseTo(2, 1);
    expect(w.find('.vnc-screen').element.style.width).not.toBe('100%');
    w.vm.setZoom(50);
    expect(w.vm.zoom).toBe(4);
    await flushPromises();
    await w.find('[data-test="fit"]').trigger('click');
    expect(w.vm.zoom).toBe(1);
    expect(w.find('.vnc-screen').element.style.width).toBe('100%');
  });

  it('keeps desktops, resolution and Disconnect behind More', async () => {
    const { w } = await connected();
    const panel = w.find('#screen-more');
    expect(panel.classes()).toContain('max-sm:hidden');
    await w.find('[data-test="more"]').trigger('click');
    expect(w.find('[data-test="more"]').attributes('aria-expanded')).toBe('true');
    expect(w.find('#screen-more').classes()).not.toContain('max-sm:hidden');
    expect(w.find('#screen-more [data-test="desktops"]').exists()).toBe(true);
  });

  it('types on the Mac, with the keys the iPhone lacks', async () => {
    const { w, rfb } = await connected();
    await w.find('[data-test="keyboard"]').trigger('click');
    const box = w.find('[data-test="screen-type"]').element;
    expect(document.activeElement).toBe(box);
    expect(w.find('[data-test="screen-keys"]').isVisible()).toBe(true);
    box.dispatchEvent(new InputEvent('input', { inputType: 'insertText', data: 'hi' }));
    box.dispatchEvent(new InputEvent('input', { inputType: 'deleteContentBackward' }));
    expect(rfb.sendKey.mock.calls).toEqual([[0x68, null], [0x69, null], [KEYSYM.backspace, null]]);
    expect(box.value).toBe('  ');
  });

  it('holds ⌘ for the next key only', async () => {
    const { w, rfb } = await connected();
    await w.find('[data-test="keyboard"]').trigger('click');
    const key = name => w.find(`[data-key="${name}"]`);
    const tap = async el => { await el.trigger('pointerdown'); await el.trigger('pointerup'); };
    await tap(key('cmd'));
    expect(key('cmd').attributes('aria-pressed')).toBe('true');
    const box = w.find('[data-test="screen-type"]').element;
    box.dispatchEvent(new InputEvent('input', { inputType: 'insertText', data: 'c' }));
    await tap(key('tab'));
    expect(rfb.sendKey.mock.calls).toEqual([
      [KEYSYM.cmd, null, true], [0x63, null], [KEYSYM.cmd, null, false],
      [KEYSYM.tab, null],
    ]);
    await flushPromises();
    expect(key('cmd').attributes('aria-pressed')).toBe('false');
  });
});
