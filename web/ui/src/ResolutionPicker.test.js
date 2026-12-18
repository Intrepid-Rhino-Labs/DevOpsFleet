import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { flushPromises, mount } from '@vue/test-utils';
import ResolutionPicker from './ResolutionPicker.vue';

const mode = (w, h, pw, ph) => ({ id: `${pw}x${ph}@${w}x${h}`, width: w, height: h, pixel_width: pw, pixel_height: ph, retina: pw > w });
const MODES = [mode(1920, 1200, 3840, 2400), mode(1680, 1050, 3360, 2100), mode(1440, 900, 1440, 900), mode(1280, 800, 1280, 800)];
const state = (current, changed) => ({ current, original: '3360x2100@1680x1050', changed, modes: MODES });

describe('ResolutionPicker', () => {
  let calls;
  beforeEach(() => {
    calls = [];
    vi.stubGlobal('fetch', vi.fn(async (url, opts = {}) => {
      calls.push({ url, ...opts });
      if (!opts.method) return { ok: true, json: async () => state('3360x2100@1680x1050', false) };
      const { mode: m } = JSON.parse(opts.body);
      const cur = m === 'original' ? '3360x2100@1680x1050' : m;
      return { ok: true, json: async () => state(cur, cur !== '3360x2100@1680x1050') };
    }));
  });
  afterEach(() => vi.unstubAllGlobals());

  it('offers only modes no larger than the normal one, with the pixel saving', async () => {
    const w = mount(ResolutionPicker, { props: { machine: 'mbp' } });
    await flushPromises();
    const labels = w.findAll('option').map(o => o.text());
    expect(labels).toEqual([
      '1680×1050 Retina · normal',
      '1440×900 · 5.4× fewer pixels',
      '1280×800 · 6.9× fewer pixels',
    ]);
    expect(w.find('select').element.value).toBe('3360x2100@1680x1050');
  });

  it('switches with a protected POST and restores on request and on page close', async () => {
    const w = mount(ResolutionPicker, { props: { machine: 'mbp' } });
    await flushPromises();
    await w.find('select').setValue('1440x900@1440x900');
    await flushPromises();
    const post = calls.find(c => c.method === 'POST');
    expect(post.url).toBe('/mbp/display');
    expect(post.headers['X-Fleet-Request']).toBe('1');
    expect(JSON.parse(post.body)).toEqual({ mode: '1440x900@1440x900' });
    expect(w.find('[data-test="changed-note"]').exists()).toBe(true);

    window.dispatchEvent(new Event('pagehide'));
    await flushPromises();
    const last = calls.at(-1);
    expect(JSON.parse(last.body)).toEqual({ mode: 'original' });
    expect(last.keepalive).toBe(true);
    expect(w.find('[data-test="changed-note"]').exists()).toBe(false);

    calls.length = 0;
    await w.vm.restore();
    expect(calls).toHaveLength(0); // nothing changed, nothing to restore
  });
});
