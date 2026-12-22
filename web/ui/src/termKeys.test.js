import { describe, expect, it, vi } from 'vitest';
import { StickyCtrl, createKeyBar, followKeyboard, keyData, withCtrl } from './termKeys.js';

describe('keyData', () => {
  it('sends Tab, Esc and the symbols as typed', () => {
    expect(keyData('tab')).toBe('\t');
    expect(keyData('esc')).toBe('\x1b');
    expect(keyData('|')).toBe('|');
    expect(keyData('nonsense')).toBe('');
  });
  it('sends arrows in the mode the program asked for', () => {
    expect(keyData('up')).toBe('\x1b[A');
    expect(keyData('left', true)).toBe('\x1bOD');
  });
});

describe('Ctrl', () => {
  it('turns a letter into its control character', () => {
    expect(withCtrl('c')).toBe('\x03');
    expect(withCtrl('R')).toBe('\x12');
    expect(withCtrl('[')).toBe('\x1b');
    expect(withCtrl(' ')).toBe('\x00');
    expect(withCtrl('?')).toBe('\x7f');
    expect(withCtrl('1')).toBe('1');
    expect(withCtrl('ls')).toBe('ls');
  });
  it('holds for one character after one tap', () => {
    const seen = [];
    const c = new StickyCtrl(s => seen.push(s));
    expect(c.apply('c')).toBe('c');
    c.tap();
    expect(c.apply('c')).toBe('\x03');
    expect(c.apply('c')).toBe('c');
    expect(seen).toEqual(['once', 'off']);
  });
  it('locks after two taps and lets go after three', () => {
    const c = new StickyCtrl();
    c.tap(); c.tap();
    expect([c.apply('a'), c.apply('e')]).toEqual(['\x01', '\x05']);
    c.tap();
    expect(c.apply('a')).toBe('a');
  });
  it('leaves a word iOS put in alone, and stays held', () => {
    const c = new StickyCtrl();
    c.tap();
    expect(c.apply('hello')).toBe('hello');
    expect(c.apply('d')).toBe('\x04');
  });
});

function tap(el) {
  el.dispatchEvent(new Event('pointerdown', { cancelable: true }));
  el.dispatchEvent(new Event('pointerup', { cancelable: true }));
}

describe('the key bar', () => {
  const make = () => {
    const send = vi.fn(), paste = vi.fn();
    const ctrl = new StickyCtrl(s => kb.showCtrl(s));
    const kb = createKeyBar(document, { send, paste, ctrl });
    const key = name => kb.bar.querySelector(`[data-key="${name}"]`);
    return { send, paste, ctrl, kb, key };
  };

  it('is a toolbar of buttons that never take focus', () => {
    const { kb } = make();
    expect(kb.bar.getAttribute('role')).toBe('toolbar');
    expect([...kb.bar.querySelectorAll('button')].every(b => b.tabIndex === -1)).toBe(true);
  });
  it('keeps focus where it is when pressed', () => {
    const { key } = make();
    const down = new Event('pointerdown', { cancelable: true });
    key('tab').dispatchEvent(down);
    expect(down.defaultPrevented).toBe(true);
  });
  it('sends a key when the finger lifts', () => {
    const { send, key } = make();
    tap(key('tab'));
    tap(key('up'));
    expect(send.mock.calls).toEqual([['tab'], ['up']]);
  });
  it("doesn't send a key when the bar was scrolled instead", () => {
    const { send, key } = make();
    key('esc').dispatchEvent(new Event('pointerdown', { cancelable: true }));
    key('esc').dispatchEvent(new Event('pointercancel'));
    key('esc').dispatchEvent(new Event('pointerup', { cancelable: true }));
    expect(send).not.toHaveBeenCalled();
  });
  it('shows Ctrl held and locked', () => {
    const { key, ctrl } = make();
    tap(key('ctrl'));
    expect(key('ctrl').getAttribute('aria-pressed')).toBe('true');
    tap(key('ctrl'));
    expect(key('ctrl').classList.contains('locked')).toBe(true);
    tap(key('ctrl'));
    expect(key('ctrl').getAttribute('aria-pressed')).toBe('false');
    expect(ctrl.state).toBe('off');
  });
  it('pastes', () => {
    const { paste, send, key } = make();
    tap(key('paste'));
    expect(paste).toHaveBeenCalledOnce();
    expect(send).not.toHaveBeenCalled();
  });
});

describe('followKeyboard', () => {
  it('sets the visible area, and follows it as the keyboard opens', () => {
    const listeners = {};
    const vv = { offsetTop: 0, height: 800, addEventListener: (t, f) => (listeners[t] = f), removeEventListener: vi.fn() };
    const el = document.createElement('div');
    const stop = followKeyboard(el, { visualViewport: vv });
    expect(el.style.getPropertyValue('--vv-height')).toBe('800px');
    vv.height = 450;
    vv.offsetTop = 20;
    listeners.resize();
    expect(el.style.getPropertyValue('--vv-height')).toBe('450px');
    expect(el.style.getPropertyValue('--vv-top')).toBe('20px');
    stop();
    expect(vv.removeEventListener).toHaveBeenCalledTimes(2);
  });
  it('does nothing without a visual viewport', () => {
    expect(followKeyboard(document.createElement('div'), {})).toBeTypeOf('function');
  });
});
