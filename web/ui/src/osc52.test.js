import { describe, expect, it, vi } from 'vitest';
import { handleOsc52, MAX_BYTES, parseOsc52 } from './osc52.js';

const b64 = s => btoa(String.fromCharCode(...new TextEncoder().encode(s)));

describe('parseOsc52', () => {
  it('decodes UTF-8 text for any selection target', () => {
    expect(parseOsc52(`c;${b64('sudo du -xhd2 / ✓')}`)).toEqual({ kind: 'copy', text: 'sudo du -xhd2 / ✓' });
    expect(parseOsc52(`;${b64('x')}`)).toEqual({ kind: 'copy', text: 'x' });
  });
  it('refuses clipboard queries and odd input', () => {
    expect(parseOsc52('c;?').kind).toBe('query');
    expect(parseOsc52('c;').kind).toBe('clear');
    expect(parseOsc52('no separator').kind).toBe('invalid');
    expect(parseOsc52('c;***not base64***').kind).toBe('invalid');
    expect(parseOsc52(`c;${'A'.repeat(Math.ceil(MAX_BYTES / 3) * 4 + 4)}`).kind).toBe('too-large');
  });
});

describe('handleOsc52', () => {
  const clip = () => ({ writeText: vi.fn(async () => {}) });

  it('copies from the focused pane', async () => {
    const clipboard = clip();
    expect(await handleOsc52(`c;${b64('hello')}`, { focused: true, clipboard })).toBe('copied');
    expect(clipboard.writeText).toHaveBeenCalledWith('hello');
  });

  it('ignores copies from a pane the user is not in', async () => {
    const clipboard = clip();
    expect(await handleOsc52(`c;${b64('evil')}`, { focused: false, clipboard })).toBe('ignored-unfocused');
    expect(clipboard.writeText).not.toHaveBeenCalled();
  });

  it('never answers a read query', async () => {
    const clipboard = { writeText: vi.fn(), readText: vi.fn() };
    expect(await handleOsc52('c;?', { focused: true, clipboard })).toBe('query');
    expect(clipboard.readText).not.toHaveBeenCalled();
    expect(clipboard.writeText).not.toHaveBeenCalled();
  });

  it('hands the text to the fallback when the browser refuses', async () => {
    const fallback = vi.fn();
    const clipboard = { writeText: vi.fn(async () => { throw new DOMException('no activation', 'NotAllowedError'); }) };
    expect(await handleOsc52(`c;${b64('later')}`, { focused: true, clipboard, fallback })).toBe('fallback');
    expect(fallback).toHaveBeenCalledWith('later');
  });
});
