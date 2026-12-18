import { afterEach, describe, expect, it, vi } from 'vitest';
import { flushPromises, mount } from '@vue/test-utils';
import Join from './Join.vue';

describe('Join page', () => {
  afterEach(() => vi.unstubAllGlobals());

  it('shows the one-line command and the release checksum', async () => {
    vi.stubGlobal('fetch', vi.fn(async () => ({ ok: true, json: async () => ({ version: '0.1.0', url: 'https://example/Fleet-0.1.0.zip', sha256: 'ab'.repeat(32) }) })));
    const w = mount(Join);
    await flushPromises();
    expect(w.find('[data-test="command"]').text()).toBe('curl -fsSL http://localhost:3000/join.sh | bash');
    expect(w.text()).toContain('Fleet 0.1.0');
    expect(w.find('[data-test="sha"]').text()).toBe('ab'.repeat(32));
  });

  it('says so when nothing is released yet', async () => {
    vi.stubGlobal('fetch', vi.fn(async () => ({ ok: false, status: 404 })));
    const w = mount(Join);
    await flushPromises();
    expect(w.find('[data-test="no-release"]').exists()).toBe(true);
    expect(w.find('[data-test="command"]').exists()).toBe(false);
  });
});
