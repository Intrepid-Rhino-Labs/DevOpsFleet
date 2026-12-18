import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { reloadWhenAway, watchVersion } from './versionWatch.js';

const reply = build => ({ ok: true, json: async () => ({ build }) });
const flush = () => new Promise(r => setTimeout(r, 0));

function setHidden(hidden) {
  Object.defineProperty(document, 'hidden', { configurable: true, get: () => hidden });
  document.dispatchEvent(new Event('visibilitychange'));
}

describe('watchVersion', () => {
  afterEach(() => setHidden(false));

  it('fires only when the build changes, checking again when the tab comes back', async () => {
    const builds = ['a', 'a', 'b'];
    const fetchImpl = vi.fn(async () => reply(builds.shift()));
    const onChange = vi.fn();
    const stop = watchVersion(onChange, { fetchImpl, every: 1e9 });
    await flush();
    setHidden(false);
    await flush();
    expect(onChange).not.toHaveBeenCalled();
    setHidden(false);
    await flush();
    expect(onChange).toHaveBeenCalledWith('b');
    expect(fetchImpl).toHaveBeenCalledWith('/version.json', { cache: 'no-store' });
    stop();
  });

  it('ignores failed or empty replies', async () => {
    const replies = [{ ok: false }, reply(''), reply('a'), reply('a')];
    const onChange = vi.fn();
    const stop = watchVersion(onChange, { fetchImpl: async () => replies.shift(), every: 1e9 });
    for (let i = 0; i < 3; i++) { setHidden(false); await flush(); }
    expect(onChange).not.toHaveBeenCalled();
    stop();
  });
});

describe('reloadWhenAway', () => {
  let reload;
  beforeEach(() => {
    reload = vi.fn();
    vi.stubGlobal('location', { reload });
  });
  afterEach(() => { vi.unstubAllGlobals(); setHidden(false); });

  it('reloads at once in a background tab', () => {
    setHidden(true);
    reloadWhenAway()();
    expect(reload).toHaveBeenCalledTimes(1);
  });

  it('in a visible tab, notifies and waits for the next return', () => {
    setHidden(false);
    const notify = vi.fn();
    const handler = reloadWhenAway(notify);
    handler();
    expect(notify).toHaveBeenCalled();
    expect(reload).not.toHaveBeenCalled();
    setHidden(true);
    expect(reload).not.toHaveBeenCalled();
    setHidden(false);
    expect(reload).toHaveBeenCalledTimes(1);
  });
});
