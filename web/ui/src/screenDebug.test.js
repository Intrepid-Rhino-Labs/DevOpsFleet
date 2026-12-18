import { describe, expect, it } from 'vitest';
import { attachDebug, debugEnabled } from './screenDebug.js';

function fakeRfb() {
  const ws = new EventTarget();
  return {
    ws,
    _FBU: { encoding: null },
    _fbWidth: 2880, _fbHeight: 1800, _fbName: 'MacBook-Pro',
    _sock: { _websocket: ws },
    _cursor: { change() { return 'changed'; } },
    _handleRect() { return this._FBU.encoding !== 999; }, // 999 = incomplete rect
  };
}

describe('screenDebug', () => {
  it('only with ?debug', () => {
    expect(debugEnabled('?debug')).toBe(true);
    expect(debugEnabled('?x=1')).toBe(false);
  });

  it('counts rects by encoding, cursor updates, bytes and turns on the dot cursor', () => {
    const r = fakeRfb();
    const d = attachDebug(r, document.createElement('div'));
    expect(r.showDotCursor).toBe(true);

    for (const enc of [16, 16, 0, -239, 999]) { r._FBU.encoding = enc; r._handleRect(); }
    expect(r._cursor.change(new Uint8Array([0, 0, 0, 0]), 0, 0, 1, 1)).toBe('changed');
    r._cursor.change(new Uint8Array([0, 0, 0, 255]), 0, 0, 1, 1);
    const msg = new Event('message');
    msg.data = new ArrayBuffer(2048);
    r.ws.dispatchEvent(msg);

    const rep = d.report();
    expect(rep.framebuffer).toBe('2880x1800');
    expect(rep.rects).toEqual({ ZRLE: 2, Raw: 1, Cursor: 1 });
    expect(Object.keys(rep.decodeMs)).toContain('999');
    expect(rep.cursorUpdates).toBe(2);
    expect(rep.cursorTransparent).toBe(1);
    expect(rep.wsMessages).toBe(1);
    expect(rep.mbTotal).toBe(0);
    d.detach();
  });
});
