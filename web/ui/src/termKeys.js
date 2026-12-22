// The key bar a phone's terminal gets above its keyboard: the keys an iPhone keyboard doesn't have.

export const KEYS = [
  { name: 'tab', label: 'Tab' },
  { name: 'esc', label: 'Esc' },
  { name: 'ctrl', label: 'Ctrl', toggle: true },
  { name: 'up', label: '↑', aria: 'Up arrow' },
  { name: 'down', label: '↓', aria: 'Down arrow' },
  { name: 'left', label: '←', aria: 'Left arrow' },
  { name: 'right', label: '→', aria: 'Right arrow' },
  { name: '~', label: '~', aria: 'Tilde' },
  { name: '/', label: '/', aria: 'Slash' },
  { name: '|', label: '|', aria: 'Pipe' },
  { name: '-', label: '-', aria: 'Dash' },
  { name: 'paste', label: 'Paste' },
];

const ARROWS = { up: 'A', down: 'B', right: 'C', left: 'D' };

// What a key sends to the terminal. appCursor: the program asked for application cursor keys (vim, less).
export function keyData(name, appCursor = false) {
  if (name === 'tab') return '\t';
  if (name === 'esc') return '\x1b';
  if (ARROWS[name]) return (appCursor ? '\x1bO' : '\x1b[') + ARROWS[name];
  if (['~', '/', '|', '-'].includes(name)) return name;
  return '';
}

// One typed character as Ctrl-character: Ctrl-C is \x03. Anything else is returned unchanged.
export function withCtrl(d) {
  if (d.length !== 1) return d;
  if (d === ' ' || d === '@') return '\x00';
  if (d === '?') return '\x7f';
  const c = d.toUpperCase().charCodeAt(0);
  return c >= 64 && c <= 95 ? String.fromCharCode(c - 64) : d;
}

// The sticky Ctrl key: one tap holds it for the next character, a second tap locks it, a third lets go.
export class StickyCtrl {
  constructor(onChange = () => {}) {
    this.state = 'off';
    this.onChange = onChange;
  }

  tap() {
    this.state = { off: 'once', once: 'lock', lock: 'off' }[this.state];
    this.onChange(this.state);
  }

  // Typed text, with Ctrl applied when it's held. Text of more than one character (a word iOS put in) passes
  // as it is and leaves Ctrl held.
  apply(d) {
    if (this.state === 'off' || d.length !== 1) return d;
    const out = withCtrl(d);
    if (this.state === 'once') {
      this.state = 'off';
      this.onChange(this.state);
    }
    return out;
  }
}

// Builds the bar. send(name) runs for each key but Ctrl and Paste. Buttons never take focus, so the
// keyboard stays open; a key runs when the finger lifts, unless the bar was scrolled instead.
export function createKeyBar(doc, { send, paste, ctrl }) {
  const bar = doc.createElement('div');
  bar.className = 'keybar';
  bar.setAttribute('role', 'toolbar');
  bar.setAttribute('aria-label', 'Terminal keys');
  bar.hidden = true;
  let ctrlBtn = null;
  for (const k of KEYS) {
    const b = doc.createElement('button');
    b.type = 'button';
    b.className = 'key';
    b.textContent = k.label;
    b.tabIndex = -1;
    b.dataset.key = k.name;
    if (k.aria) b.setAttribute('aria-label', k.aria);
    if (k.toggle) {
      b.setAttribute('aria-pressed', 'false');
      ctrlBtn = b;
    }
    let pressed = false;
    b.addEventListener('pointerdown', e => { e.preventDefault(); pressed = true; });
    b.addEventListener('pointercancel', () => { pressed = false; });
    b.addEventListener('pointerup', e => {
      if (!pressed) return;
      pressed = false;
      e.preventDefault();
      if (k.name === 'ctrl') ctrl.tap();
      else if (k.name === 'paste') paste();
      else send(k.name);
    });
    bar.append(b);
  }
  const showCtrl = state => {
    ctrlBtn.setAttribute('aria-pressed', String(state !== 'off'));
    ctrlBtn.classList.toggle('locked', state === 'lock');
  };
  return { bar, showCtrl };
}

// Keeps the page inside the part of the screen the on-screen keyboard leaves free. iOS shrinks only the visual
// viewport, so the page's own height would run under the keyboard. Sets --vv-top and --vv-height on el.
export function followKeyboard(el, win = window) {
  const vv = win.visualViewport;
  if (!vv) return () => {};
  const place = () => {
    el.style.setProperty('--vv-top', `${vv.offsetTop}px`);
    el.style.setProperty('--vv-height', `${vv.height}px`);
  };
  vv.addEventListener('resize', place);
  vv.addEventListener('scroll', place);
  place();
  return () => {
    vv.removeEventListener('resize', place);
    vv.removeEventListener('scroll', place);
  };
}
