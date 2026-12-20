import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { flushPromises, mount } from '@vue/test-utils';

const auth = { authState: vi.fn() };
vi.mock('./auth.js', () => auth);
const built = { UI_VERSION: '1.2.3' };
vi.mock('./uiVersion.js', () => ({ get UI_VERSION() { return built.UI_VERSION; } }));
const { default: VersionFooter } = await import('./VersionFooter.vue');

describe('VersionFooter', () => {
  beforeEach(() => { vi.useFakeTimers(); built.UI_VERSION = '1.2.3'; });
  afterEach(() => { vi.useRealTimers(); vi.clearAllMocks(); });
  const open = async () => {
    const w = mount(VersionFooter);
    await flushPromises();
    return w;
  };

  it("shows the page's version and the server's, and offers a reload once they differ", async () => {
    auth.authState.mockResolvedValue({ version: '1.2.3' });
    const w = await open();
    expect(w.text()).toBe('Fleet · UI 1.2.3 · Server 1.2.3');
    auth.authState.mockResolvedValue({ version: '1.2.4' });
    await vi.advanceTimersByTimeAsync(60000);
    expect(w.text()).toContain('UI 1.2.3 · Server 1.2.4');
    expect(w.find('[data-test="reload"]').exists()).toBe(true);
    auth.authState.mockRejectedValue(new Error('down'));
    await vi.advanceTimersByTimeAsync(60000);
    expect(w.text()).toContain('Server 1.2.4');
    w.unmount();
    const before = auth.authState.mock.calls.length;
    await vi.advanceTimersByTimeAsync(120000);
    expect(auth.authState.mock.calls).toHaveLength(before);
  });

  it("says when the server's isn't known, and asks no reload of a development build", async () => {
    auth.authState.mockResolvedValue({});
    expect((await open()).text()).toBe('Fleet · UI 1.2.3 · Server not known');
    built.UI_VERSION = 'dev';
    auth.authState.mockResolvedValue({ version: '1.2.4' });
    expect((await open()).find('[data-test="reload"]').exists()).toBe(false);
  });
});
