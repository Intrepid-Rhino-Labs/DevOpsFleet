// Runs the terminal page (public/static/term.js) in jsdom, with stand-ins for xterm, the websocket and the relay.
import { readFileSync } from 'node:fs';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import * as layout from './termLayout.js';
import * as keys from './termKeys.js';

// vitest runs from web/ui.
const PAGE = readFileSync('public/static/term.js', 'utf8');
const HTML = readFileSync('public/term.html', 'utf8');

class FakeTerm {
  constructor() {
    this.sent = [];
    this.cols = 80;
    this.rows = 24;
    this.modes = { applicationCursorKeysMode: false };
    this.parser = { registerOscHandler() {} };
    this.textarea = document.createElement('textarea');
    this.dataHandlers = [];
  }
  loadAddon() {}
  open(el) { el.append(this.textarea); }
  attachCustomKeyEventHandler() {}
  onData(f) { this.dataHandlers.push(f); }
  onBinary() {}
  onResize() {}
  focus() { this.textarea.focus(); }
  reset() {}
  write() {}
  paste(t) { this.pasted = t; }
  dispose() {}
  type(d) { this.dataHandlers.forEach(f => f(d)); }
}

let sockets, saved;
class FakeSocket {
  static OPEN = 1;
  constructor(url) { this.url = url; this.readyState = 1; this.sent = []; sockets.push(this); }
  send(d) { this.sent.push(typeof d === 'string' ? d : new TextDecoder().decode(d)); }
  close() {}
}

// Each test's page adds listeners to the one window; take the last page's away first.
let pageListeners = [];
const realAdd = window.addEventListener.bind(window);
window.addEventListener = (...args) => { pageListeners.push(args); realAdd(...args); };
function closePage() {
  for (const args of pageListeners) window.removeEventListener(...args);
  pageListeners = [];
}

async function openPage({ phone = false, saved: layoutSaved = {}, live = ['a1', 'b2', 'c3'], hash = '' } = {}) {
  closePage();
  sockets = [];
  saved = [];
  document.documentElement.innerHTML = HTML.replace(/<script[^>]*><\/script>/g, '');
  history.replaceState(null, '', `/mac1/${hash}`);
  const terms = [];
  Element.prototype.scrollIntoView ??= () => {}; // jsdom has none
  Object.assign(window, {
    fleetTerm: { ...layout, ...keys },
    Terminal: class extends FakeTerm { constructor() { super(); terms.push(this); } },
    FitAddon: { FitAddon: class { fit() {} } },
    WebLinksAddon: { WebLinksAddon: class {} },
    WebSocket: FakeSocket,
    ResizeObserver: class { observe() {} },
    matchMedia: () => ({ matches: phone, addEventListener() {} }),
    confirm: () => true,
    requestAnimationFrame: f => f(),
    fetch: vi.fn(async (url, opts) => {
      if (opts?.method === 'PUT') { saved.push(JSON.parse(opts.body)); return { ok: true }; }
      if (url.startsWith('/api/layout')) return { ok: true, json: async () => layoutSaved };
      return { ok: true, json: async () => [{ id: 'mac1', label: 'Mac', online: true, sessions: live.map(id => ({ id })) }] };
    }),
  });
  new Function(PAGE)();
  await vi.waitFor(() => expect(document.querySelector('.pane')).not.toBeNull());
  return { terms };
}

const tabNames = () => [...document.querySelectorAll('#tabs [role="tab"]')].map(t => t.textContent);
const selected = () => document.querySelector('#tabs [aria-selected="true"]')?.textContent;
const shownPanes = () => document.querySelectorAll('#workspace .pane').length;
const lastSave = async () => { await vi.waitFor(() => expect(saved.length).toBeGreaterThan(0)); return saved.at(-1); };

beforeEach(() => vi.useFakeTimers({ toFake: ['setTimeout', 'clearTimeout'] }));
afterEach(() => vi.useRealTimers());

const twoTabs = {
  tabs: [{ pane: 'a1' }, { split: 'row', ratio: 0.5, a: { pane: 'b2' }, b: { pane: 'c3' } }],
  active: 1, focus: 'c3',
  sessions: [{ id: 'a1', title: 'one' }, { id: 'b2', title: 'two' }, { id: 'c3', title: 'three' }],
};

describe('the terminal page on a Mac', () => {
  it('hides the tab strip with one tab, and splits as before', async () => {
    await openPage({ saved: { tree: { pane: 'a1' } }, live: ['a1'] });
    expect(document.getElementById('tabs').hidden).toBe(true);
    document.getElementById('split-right').click();
    expect(shownPanes()).toBe(2);
    expect(document.getElementById('tabs').hidden).toBe(true);
  });

  it('shows the open tab, with its splits, and saves tabs', async () => {
    await openPage({ saved: twoTabs });
    expect(tabNames()).toEqual(['one', 'three +1']);
    expect(selected()).toBe('three +1');
    expect(shownPanes()).toBe(2);
    document.querySelector('#tabs [role="tab"]').click();
    expect(shownPanes()).toBe(1);
    vi.advanceTimersByTime(500);
    const s = await lastSave();
    expect(s.active).toBe(0);
    expect(s.tabs).toHaveLength(2);
    expect(s.tree).toEqual({ pane: 'a1' });
  });

  it('opens a new tab from the button and from ⌃⇧T, and switches with ⌘2', async () => {
    await openPage({ saved: { tree: { pane: 'a1' } }, live: ['a1'] });
    document.getElementById('new-tab').click();
    expect(tabNames()).toHaveLength(2);
    window.dispatchEvent(new KeyboardEvent('keydown', { ctrlKey: true, shiftKey: true, code: 'KeyT', key: 'T' }));
    expect(tabNames()).toHaveLength(3);
    expect(sockets.filter(s => s.url.includes('create=1'))).toHaveLength(2);
    window.dispatchEvent(new KeyboardEvent('keydown', { metaKey: true, code: 'Digit1', key: '1' }));
    expect(document.querySelectorAll('#tabs [role="tab"]')[0].getAttribute('aria-selected')).toBe('true');
  });

  it('closing a tab ends each of its sessions', async () => {
    await openPage({ saved: twoTabs });
    document.querySelector('#tabs .tab-close').click();
    const kills = sockets.filter(s => s.url.includes('action=kill')).map(s => s.url.match(/session=(\w+)/)[1]);
    expect(kills.sort()).toEqual(['b2', 'c3']);
    expect(document.getElementById('tabs').hidden).toBe(true);
    expect(shownPanes()).toBe(1);
  });

  it('leaves out an ended session, and its tab', async () => {
    await openPage({ saved: twoTabs, live: ['b2', 'c3'] });
    expect(document.getElementById('tabs').hidden).toBe(true);
    expect(shownPanes()).toBe(2);
  });
});

describe('the terminal page on a phone', () => {
  it('shows one pane, and lists every pane as a tab', async () => {
    await openPage({ phone: true, saved: twoTabs });
    expect(document.body.classList.contains('phone')).toBe(true);
    expect(shownPanes()).toBe(1);
    expect(tabNames()).toEqual(['one', 'two', 'three']);
    expect(selected()).toBe('three');
    document.querySelectorAll('#tabs [role="tab"]')[0].click();
    expect(selected()).toBe('one');
    expect(shownPanes()).toBe(1);
  });

  it('opens a new session as a tab, never a split', async () => {
    await openPage({ phone: true, saved: twoTabs });
    document.getElementById('split-right').click();
    document.getElementById('new-tab').click();
    vi.advanceTimersByTime(500);
    const s = await lastSave();
    expect(s.tabs).toHaveLength(4);
    expect(s.tabs[1]).toEqual(twoTabs.tabs[1]);
    expect(tabNames()).toHaveLength(5);
  });

  it('× ends only the pane shown', async () => {
    await openPage({ phone: true, saved: twoTabs });
    document.querySelector('#tabs .tab-close').click();
    expect(sockets.filter(s => s.url.includes('action=kill')).map(s => s.url)).toEqual([expect.stringContaining('session=c3')]);
    expect(tabNames()).toEqual(['one', 'two']);
  });

  it('shows the key bar while a terminal has focus, and its keys reach the shown session', async () => {
    const { terms } = await openPage({ phone: true, saved: { tree: { pane: 'a1' } }, live: ['a1'] });
    const bar = document.querySelector('.keybar');
    terms[0].textarea.focus();
    expect(bar.hidden).toBe(false);
    expect(terms[0].textarea.getAttribute('autocapitalize')).toBe('off');
    const ws = sockets.find(s => s.url.includes('session=a1') && !s.url.includes('action'));
    const tap = name => {
      const b = bar.querySelector(`[data-key="${name}"]`);
      b.dispatchEvent(new Event('pointerdown', { cancelable: true }));
      b.dispatchEvent(new Event('pointerup', { cancelable: true }));
    };
    tap('tab');
    tap('ctrl');
    terms[0].type('c');
    terms[0].type('c');
    expect(ws.sent.filter(d => !d.startsWith('{'))).toEqual(['\t', '\x03', 'c']);
    terms[0].textarea.blur();
    vi.advanceTimersByTime(1);
    expect(bar.hidden).toBe(true);
  });
});
