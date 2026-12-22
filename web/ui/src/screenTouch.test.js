import { describe, expect, it, vi } from 'vitest';
import { Gestures, HOLD_MS, MAX_ZOOM, attachTouch, clampZoom, keepPoint, keysFromInput, keysymFor, zoomBox } from './screenTouch.js';

function setup() {
  const calls = [];
  const out = new Proxy({}, { get: (_, name) => (...args) => calls.push([name, ...args.map(a => (typeof a === 'number' ? Math.round(a * 100) / 100 : a))]) });
  let t = 0;
  let timer = null;
  const g = new Gestures(out, {
    now: () => t,
    setTimer: (f, ms) => (timer = { f, at: t + ms }),
    clearTimer: () => (timer = null),
  });
  const wait = ms => {
    t += ms;
    if (timer && timer.at <= t) { const f = timer.f; timer = null; f(); }
  };
  return { g, calls, wait };
}

describe('Gestures', () => {
  it('a tap clicks where it lands', () => {
    const { g, calls } = setup();
    g.down(1, 50, 60);
    g.move(1, 53, 62);
    g.up(1);
    expect(calls).toEqual([['click', 53, 62, 0]]);
  });

  it('two taps are two clicks, which the Mac reads as a double-click', () => {
    const { g, calls, wait } = setup();
    g.down(1, 50, 60); g.up(1);
    wait(120);
    g.down(2, 51, 60); g.up(2);
    expect(calls.map(c => c[0])).toEqual(['click', 'click']);
  });

  it('dragging one finger moves the view, and clicks nothing', () => {
    const { g, calls } = setup();
    g.down(1, 100, 100);
    g.move(1, 80, 100);
    g.move(1, 70, 90);
    g.up(1);
    expect(calls).toEqual([['pan', 20, 0], ['pan', 10, 10]]);
  });

  it('holding, then dragging, drags with the button down', () => {
    const { g, calls, wait } = setup();
    g.down(1, 10, 10);
    wait(HOLD_MS);
    g.move(1, 40, 50);
    g.up(1);
    expect(calls).toEqual([['move', 10, 10], ['down', 10, 10, 0], ['move', 40, 50], ['up', 40, 50, 0]]);
  });

  it('a two-finger tap right-clicks between the fingers', () => {
    const { g, calls, wait } = setup();
    g.down(1, 100, 100);
    g.down(2, 200, 100);
    wait(150);
    g.up(1);
    g.up(2);
    expect(calls).toEqual([['click', 150, 100, 2]]);
  });

  it('a slow two-finger press does nothing', () => {
    const { g, calls, wait } = setup();
    g.down(1, 100, 100);
    g.down(2, 200, 100);
    wait(900);
    g.up(1); g.up(2);
    expect(calls).toEqual([]);
  });

  it('two fingers moving together scroll the Mac', () => {
    const { g, calls } = setup();
    g.down(1, 100, 300);
    g.down(2, 200, 300);
    g.move(1, 100, 260);
    g.move(2, 200, 260);
    g.up(1); g.up(2);
    expect(calls.every(c => c[0] === 'wheel')).toBe(true);
    const dy = calls.reduce((n, c) => n + c[4], 0);
    expect(dy).toBe(40); // fingers up 40 px: scroll down, as on a trackpad
  });

  it('pinching zooms about the point between the fingers', () => {
    const { g, calls } = setup();
    g.down(1, 100, 100);
    g.down(2, 200, 100);
    g.move(1, 50, 100);
    g.move(2, 250, 100);
    g.up(1); g.up(2);
    expect(calls.every(c => c[0] === 'pinch')).toBe(true);
    expect(calls.reduce((k, c) => k * c[1], 1)).toBeCloseTo(2, 1);
    expect(calls.at(-1).slice(2)).toEqual([150, 100]);
  });

  it('a finger the system took lets go of a drag, and clicks nothing', () => {
    const { g, calls, wait } = setup();
    g.down(1, 10, 10);
    wait(HOLD_MS);
    g.cancel(1);
    expect(calls.at(-1)).toEqual(['up', 10, 10, 0]);
    g.down(2, 5, 5);
    g.cancel(2);
    expect(calls.filter(c => c[0] === 'click')).toEqual([]);
  });

  it('starts fresh once every finger is up', () => {
    const { g, calls } = setup();
    g.down(1, 0, 0); g.down(2, 100, 0); g.move(1, -50, 0); g.up(1); g.up(2);
    calls.length = 0;
    g.down(3, 20, 20); g.up(3);
    expect(calls).toEqual([['click', 20, 20, 0]]);
  });
});

describe('zoom', () => {
  it('stays between the whole screen and the most zoom', () => {
    expect([clampZoom(0.4), clampZoom(2), clampZoom(9)]).toEqual([1, 2, MAX_ZOOM]);
  });
  it('keeps the point under the fingers still', () => {
    expect(keepPoint(0, 100, 400, 800)).toBe(100);
    expect(keepPoint(100, 100, 800, 400)).toBe(0);
  });
  it("sizes the zoomed box to the Mac's screen, never smaller than the view", () => {
    expect(zoomBox(1, 390, 600, 1500, 500)).toBeNull();
    // a 3:1 screen fits 390 wide by 130 high; at 2× it's 780 × 260, and the box keeps the view's height
    expect(zoomBox(2, 390, 600, 1500, 500)).toEqual([780, 600]);
    expect(zoomBox(4, 390, 600, 1500, 500)).toEqual([1560, 600]);
    expect(zoomBox(2, 390, 600, 0, 0)).toBeNull();
  });
});

describe('attachTouch', () => {
  const touch = (target, type, touches) => {
    const e = new Event(type, { bubbles: true, cancelable: true });
    e.changedTouches = touches.map(([identifier, clientX, clientY]) => ({ identifier, clientX, clientY }));
    target.dispatchEvent(e);
    return e;
  };

  it("turns a tap into mouse events on noVNC's canvas, and hides the touch from noVNC", () => {
    const box = document.createElement('div');
    const canvas = document.createElement('canvas');
    box.append(canvas);
    const seen = [];
    for (const t of ['mousemove', 'mousedown', 'mouseup']) canvas.addEventListener(t, e => seen.push([t, e.clientX, e.clientY, e.button]));
    const noVNC = vi.fn();
    canvas.addEventListener('touchstart', noVNC);
    const stop = attachTouch(box, { canvas: () => canvas, pan: vi.fn(), pinch: vi.fn() });
    const start = touch(canvas, 'touchstart', [[7, 30, 40]]);
    touch(canvas, 'touchend', [[7, 30, 40]]);
    expect(start.defaultPrevented).toBe(true);
    expect(noVNC).not.toHaveBeenCalled();
    expect(seen).toEqual([['mousemove', 30, 40, 0], ['mousedown', 30, 40, 0], ['mouseup', 30, 40, 0]]);
    stop();
    touch(canvas, 'touchstart', [[8, 1, 1]]);
    expect(noVNC).toHaveBeenCalledOnce();
  });

  it('scrolls with wheel events', () => {
    const box = document.createElement('div');
    const canvas = document.createElement('canvas');
    box.append(canvas);
    const wheels = [];
    canvas.addEventListener('wheel', e => wheels.push(e.deltaY));
    attachTouch(box, { canvas: () => canvas, pan: vi.fn(), pinch: vi.fn() });
    touch(canvas, 'touchstart', [[1, 100, 300], [2, 200, 300]]);
    touch(canvas, 'touchmove', [[1, 100, 280], [2, 200, 280]]);
    expect(wheels.reduce((a, b) => a + b, 0)).toBeGreaterThan(0);
  });
});

describe('keys', () => {
  it('codes typed characters the way X11 does', () => {
    expect(keysymFor('a')).toBe(0x61);
    expect(keysymFor('é')).toBe(0xe9);
    expect(keysymFor('€')).toBe(0x010020ac);
    expect(keysymFor('😀')).toBe(0x0101f600);
  });
  it('reads what the iPhone keyboard typed', () => {
    expect(keysFromInput('insertText', 'hi')).toEqual(['h', 'i']);
    expect(keysFromInput('insertReplacementText', 'the')).toEqual(['t', 'h', 'e']);
    expect(keysFromInput('insertLineBreak', null)).toEqual(['enter']);
    expect(keysFromInput('insertText', 'a\n')).toEqual(['a', 'enter']);
    expect(keysFromInput('deleteContentBackward', null)).toEqual(['backspace']);
    expect(keysFromInput('formatBold', null)).toEqual([]);
  });
});
