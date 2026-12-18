// Screen-share diagnostics, on only with ?debug. Hooks noVNC 1.7 internals (_handleRect,
// _FBU, _cursor, _sock._websocket, _fbWidth); those are private and may change between versions.

const ENCODING_NAMES = {
  0: 'Raw', 1: 'CopyRect', 2: 'RRE', 5: 'Hextile', 6: 'Zlib', 7: 'Tight', 16: 'ZRLE', 21: 'JPEG',
  50: 'H264', [-260]: 'TightPNG', [-239]: 'Cursor', [0x574d5664]: 'VMwareCursor', [-223]: 'DesktopSize',
  [-308]: 'ExtendedDesktopSize', [-307]: 'DesktopName', [-224]: 'LastRect',
};

export function debugEnabled(search = window.location.search) {
  return new URLSearchParams(search).has('debug');
}

export function attachDebug(rfb, target) {
  const started = performance.now();
  const stats = {
    bytes: 0, messages: 0, rects: {}, rectMs: {}, cursorUpdates: 0, cursorTransparent: 0,
    cspViolations: [], longTasks: 0, longTaskMs: 0, framebuffer: null, canvasCursor: null,
  };
  const window1s = []; // [time, bytes] samples for a moving rate

  rfb.showDotCursor = true;

  const handleRect = rfb._handleRect.bind(rfb);
  rfb._handleRect = function () {
    const enc = this._FBU.encoding;
    const t0 = performance.now();
    const done = handleRect();
    const name = ENCODING_NAMES[enc] ?? String(enc);
    stats.rectMs[name] = (stats.rectMs[name] || 0) + (performance.now() - t0);
    if (done) stats.rects[name] = (stats.rects[name] || 0) + 1;
    return done;
  };

  const change = rfb._cursor.change.bind(rfb._cursor);
  rfb._cursor.change = (rgba, hotx, hoty, w, h) => {
    stats.cursorUpdates++;
    let visible = false;
    for (let i = 3; i < rgba.length; i += 4) if (rgba[i]) { visible = true; break; }
    if (!visible) stats.cursorTransparent++;
    return change(rgba, hotx, hoty, w, h);
  };

  const onCsp = e => stats.cspViolations.push(`${e.violatedDirective} ${e.blockedURI}`);
  document.addEventListener('securitypolicyviolation', onCsp);

  let observer = null;
  if ('PerformanceObserver' in window && PerformanceObserver.supportedEntryTypes?.includes('longtask')) {
    observer = new PerformanceObserver(list => {
      for (const e of list.getEntries()) { stats.longTasks++; stats.longTaskMs += e.duration; }
    });
    observer.observe({ type: 'longtask', buffered: false });
  }

  let hooked = null;
  const onMessage = e => {
    const n = e.data?.byteLength || 0;
    stats.bytes += n;
    stats.messages++;
    window1s.push([performance.now(), n]);
  };
  const hookSocket = () => {
    const ws = rfb._sock?._websocket;
    if (ws && ws !== hooked) {
      ws.addEventListener('message', onMessage);
      hooked = ws;
    }
  };
  hookSocket();
  const poll = setInterval(hookSocket, 250);

  function report() {
    const now = performance.now();
    while (window1s.length && now - window1s[0][0] > 5000) window1s.shift();
    const recent = window1s.reduce((n, [, b]) => n + b, 0);
    const canvas = target.querySelector('canvas');
    stats.framebuffer = rfb._fbWidth ? `${rfb._fbWidth}x${rfb._fbHeight}` : null;
    stats.canvasCursor = canvas ? getComputedStyle(canvas).cursor.slice(0, 80) : null;
    const secs = (now - started) / 1000;
    return {
      seconds: Math.round(secs),
      framebuffer: stats.framebuffer,
      desktopName: rfb._fbName || null,
      kbPerSecLast5s: Math.round(recent / 5 / 1024),
      kbPerSecAvg: Math.round(stats.bytes / secs / 1024),
      mbTotal: +(stats.bytes / 1048576).toFixed(1),
      wsMessages: stats.messages,
      rects: stats.rects,
      decodeMs: Object.fromEntries(Object.entries(stats.rectMs).map(([k, v]) => [k, Math.round(v)])),
      cursorUpdates: stats.cursorUpdates,
      cursorTransparent: stats.cursorTransparent,
      canvasCursor: stats.canvasCursor,
      cspViolations: stats.cspViolations.slice(0, 10),
      longTasks: stats.longTasks,
      longTaskMs: Math.round(stats.longTaskMs),
      userAgent: navigator.userAgent,
    };
  }

  function detach() {
    clearInterval(poll);
    document.removeEventListener('securitypolicyviolation', onCsp);
    observer?.disconnect();
    hooked?.removeEventListener('message', onMessage);
  }

  return { report, detach };
}
