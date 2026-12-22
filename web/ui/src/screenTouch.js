// Touch on a shared screen: gestures become the mouse and scroll events noVNC already handles, and pinching
// zooms the view on the phone instead of going to the Mac.
//
//   tap: click · two taps: double-click · drag: move the view · hold, then drag: drag with the button down
//   two-finger tap: right-click · two-finger drag: scroll · pinch: zoom, from the whole screen to MAX_ZOOM

export const TAP_MOVE = 10; // px a finger may move and still tap
export const HOLD_MS = 450; // how long a press must last to start a drag
export const TWO_TAP_MS = 400; // the longest a two-finger tap lasts
export const MAX_ZOOM = 8; // enough to fill a phone with the narrowest of three displays side by side

export const clampZoom = z => Math.min(MAX_ZOOM, Math.max(1, z));

// The scroll offset that keeps a point p (relative to the scroller's edge) still while the content along that
// axis grows from size from to size to.
export const keepPoint = (scroll, p, from, to) => (scroll + p) * (to / from) - p;

// The zoomed box's size, so the Mac's screen (fbW × fbH) fills it at zoom z: the screen fitted to the view,
// times z, never smaller than the view. null at the whole screen, when the box is the view itself.
export function zoomBox(z, viewW, viewH, fbW, fbH) {
  if (z <= 1 || !fbW || !fbH) return null;
  const fit = Math.min(viewW / fbW, viewH / fbH);
  return [Math.max(viewW, fbW * fit * z), Math.max(viewH, fbH * fit * z)];
}

const dist = (a, b) => Math.hypot(a.x - b.x, a.y - b.y);
const mid = (a, b) => ({ x: (a.x + b.x) / 2, y: (a.y + b.y) / 2 });

// Turns touches into actions on out: click(x, y, button), down(x, y, button), move(x, y), up(x, y, button),
// pan(dx, dy), wheel(x, y, dx, dy) and pinch(factor, x, y). Buttons are a mouse event's: 0 left, 2 right.
export class Gestures {
  // The timer functions are wrapped: browsers refuse setTimeout called as another object's method.
  constructor(out, { now = () => performance.now(), setTimer = (f, ms) => setTimeout(f, ms), clearTimer = t => clearTimeout(t) } = {}) {
    Object.assign(this, { out, now, setTimer, clearTimer });
    this.pts = new Map();
    this.mode = null; // one | pan | drag | two | pinch | scroll | done
  }

  down(id, x, y) {
    this.pts.set(id, { x, y, x0: x, y0: y });
    if (this.pts.size === 1 && this.mode === null) {
      this.mode = 'one';
      this.timer = this.setTimer(() => {
        if (this.mode !== 'one') return;
        this.mode = 'drag';
        const p = [...this.pts.values()][0];
        this.out.move(p.x, p.y);
        this.out.down(p.x, p.y, 0);
      }, HOLD_MS);
    } else if (this.pts.size === 2 && (this.mode === 'one' || this.mode === 'pan')) {
      this.clearTimer(this.timer);
      const [a, b] = this.pts.values();
      this.mode = 'two';
      this.twoAt = this.now();
      this.lastDist = this.startDist = dist(a, b);
      this.lastMid = this.startMid = mid(a, b);
    }
  }

  move(id, x, y) {
    const p = this.pts.get(id);
    if (!p) return;
    const prev = { x: p.x, y: p.y };
    p.x = x;
    p.y = y;
    if (this.mode === 'one' && Math.hypot(x - p.x0, y - p.y0) > TAP_MOVE) {
      this.clearTimer(this.timer);
      this.mode = 'pan';
      this.out.pan(p.x0 - x, p.y0 - y);
    } else if (this.mode === 'pan') {
      this.out.pan(prev.x - x, prev.y - y);
    } else if (this.mode === 'drag') {
      this.out.move(x, y);
    } else if (['two', 'pinch', 'scroll'].includes(this.mode) && this.pts.size === 2) {
      const [a, b] = this.pts.values();
      const d = dist(a, b), m = mid(a, b);
      if (this.mode === 'two') {
        if (Math.abs(d - this.startDist) > 2 * TAP_MOVE) this.mode = 'pinch';
        else if (dist(m, this.startMid) > TAP_MOVE) this.mode = 'scroll';
      }
      if (this.mode === 'pinch' && this.lastDist > 0) this.out.pinch(d / this.lastDist, m.x, m.y);
      if (this.mode === 'scroll') this.out.wheel(m.x, m.y, this.lastMid.x - m.x, this.lastMid.y - m.y);
      this.lastDist = d;
      this.lastMid = m;
    }
  }

  up(id) {
    const p = this.pts.get(id);
    if (!p) return;
    if (this.mode === 'one') {
      this.clearTimer(this.timer);
      this.out.click(p.x, p.y, 0);
    } else if (this.mode === 'drag') {
      this.out.up(p.x, p.y, 0);
    } else if (this.mode === 'two' && this.now() - this.twoAt < TWO_TAP_MS) {
      this.out.click(this.lastMid.x, this.lastMid.y, 2);
    }
    if (['two', 'pinch', 'scroll'].includes(this.mode)) this.mode = 'done';
    else if (this.mode !== 'done') this.mode = null;
    this.pts.delete(id);
    if (!this.pts.size) this.mode = null;
  }

  // The system took the touch (a phone call, a system gesture): a drag lets go, nothing else happens.
  cancel(id) {
    const p = this.pts.get(id);
    if (!p) return;
    this.clearTimer(this.timer);
    if (this.mode === 'drag') this.out.up(p.x, p.y, 0);
    this.mode = 'done';
    this.pts.delete(id);
    if (!this.pts.size) this.mode = null;
  }
}

// Sends gestures on target (the box around noVNC's canvas) to canvas() as mouse and wheel events, and takes
// the touches away from noVNC. Returns a function that stops it.
export function attachTouch(target, { canvas, pan, pinch }) {
  // While a button is down, noVNC captures the mouse and takes moves and the release from the window, which
  // also ends its capture; the canvas stops them before they get there.
  const mouse = (type, x, y, button = 0) => {
    const buttons = type === 'mouseup' ? 0 : type === 'mousedown' ? (button === 2 ? 2 : 1) : 0;
    const to = type !== 'mousedown' && document.captureElement ? window : canvas();
    to?.dispatchEvent(new MouseEvent(type, { clientX: x, clientY: y, button, buttons, bubbles: true, cancelable: true }));
  };
  const g = new Gestures({
    click: (x, y, b) => { mouse('mousemove', x, y); mouse('mousedown', x, y, b); mouse('mouseup', x, y, b); },
    down: (x, y, b) => mouse('mousedown', x, y, b),
    move: (x, y) => mouse('mousemove', x, y),
    up: (x, y, b) => mouse('mouseup', x, y, b),
    pan,
    pinch,
    wheel: (x, y, dx, dy) => {
      mouse('mousemove', x, y);
      canvas()?.dispatchEvent(new WheelEvent('wheel', { clientX: x, clientY: y, deltaX: dx, deltaY: dy, deltaMode: 0, bubbles: true, cancelable: true }));
    },
  });
  const handlers = {
    touchstart: t => g.down(t.identifier, t.clientX, t.clientY),
    touchmove: t => g.move(t.identifier, t.clientX, t.clientY),
    touchend: t => g.up(t.identifier),
    touchcancel: t => g.cancel(t.identifier),
  };
  const listeners = Object.entries(handlers).map(([type, f]) => {
    const l = e => {
      e.preventDefault(); // no mouse events of the browser's own, and no page zoom
      e.stopPropagation(); // noVNC's own touch gestures never see it
      for (const t of e.changedTouches) f(t);
    };
    target.addEventListener(type, l, { capture: true, passive: false });
    return [type, l];
  });
  return () => listeners.forEach(([type, l]) => target.removeEventListener(type, l, { capture: true }));
}

// ---------- keys ----------

// X11 key codes the Mac understands, for the keys an iPhone keyboard lacks.
export const KEYSYM = {
  backspace: 0xff08, tab: 0xff09, enter: 0xff0d, esc: 0xff1b,
  left: 0xff51, up: 0xff52, right: 0xff53, down: 0xff54,
  shift: 0xffe1, ctrl: 0xffe3, alt: 0xffe9, cmd: 0xffeb,
};

// A typed character's key code: Latin-1 as itself, anything else as X11's Unicode key code.
export function keysymFor(ch) {
  const c = ch.codePointAt(0);
  return (c >= 0x20 && c <= 0x7e) || (c >= 0xa0 && c <= 0xff) ? c : 0x01000000 + c;
}

// What one input event from the hidden text box sends, as a list of key names or characters.
export function keysFromInput(inputType, data) {
  if (inputType === 'deleteContentBackward' || inputType === 'deleteWordBackward') return ['backspace'];
  if (inputType === 'insertLineBreak' || inputType === 'insertParagraph') return ['enter'];
  if (inputType?.startsWith('insert') && data) return [...data].map(ch => (ch === '\n' ? 'enter' : ch));
  return [];
}
