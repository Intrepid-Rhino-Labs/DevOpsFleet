import { beforeEach, describe, expect, it, vi } from 'vitest';
import { flushPromises, mount } from '@vue/test-utils';

vi.mock('./signins.js', () => ({
  signInOptions: vi.fn(),
  useSaved: vi.fn(),
  forgetSaved: vi.fn(async () => null),
}));
const signins = await import('./signins.js');
const { default: SignInPanel } = await import('./SignInPanel.vue');

const BLOB = { passkey: 'pk1', salt: 's', iv: 'i', ct: 'c' };
const mountPanel = async opts => {
  signins.signInOptions.mockResolvedValue({ canSave: true, blob: null, reason: '', ...opts });
  const w = mount(SignInPanel, { props: { machine: 'mbp', label: 'MacBook Pro', user: 'AdaLovelace' } });
  await flushPromises();
  return w;
};

describe('SignInPanel', () => {
  beforeEach(() => vi.clearAllMocks());

  it('is not a form password managers save from', async () => {
    const w = await mountPanel();
    expect(w.find('form').exists()).toBe(false);
    for (const input of w.findAll('input[type="text"], input[type="password"]')) {
      const a = input.attributes();
      expect(a.autocomplete).toBe('off');
      expect(a).toHaveProperty('data-1p-ignore');
      expect(a['data-lpignore']).toBe('true');
      expect(a).toHaveProperty('data-bwignore');
      expect(a['data-form-type']).toBe('other');
      expect(a.name).not.toMatch(/^(username|password|email)$/);
    }
  });

  it('sends typed credentials, wipes the fields, and passes the save choice', async () => {
    const w = await mountPanel();
    await w.find('input[type="text"]').setValue('ada');
    await w.find('input[type="password"]').setValue('secret');
    await w.find('[data-test="save"]').setValue(true);
    await w.find('[data-test="manual"]').trigger('keydown', { key: 'Enter' });
    expect(w.emitted('submit')[0]).toEqual([{ username: 'ada', password: 'secret' }, { save: true }]);
    expect(w.find('input[type="text"]').element.value).toBe('');
    expect(w.find('input[type="password"]').element.value).toBe('');
  });

  it('hides Save when the browser cannot protect it', async () => {
    const w = await mountPanel({ canSave: false, reason: "This browser can't protect a saved sign-in with a passkey." });
    expect(w.find('[data-test="save"]').exists()).toBe(false);
    expect(w.text()).toContain("can't protect");
  });

  it('signs in with Touch ID using the prefetched blob', async () => {
    signins.useSaved.mockResolvedValue({ username: 'ada', password: 'secret' });
    const w = await mountPanel({ blob: BLOB });
    expect(w.find('[data-test="manual"]').exists()).toBe(false);
    await w.find('[data-test="touch-id"]').trigger('click');
    await flushPromises();
    expect(signins.useSaved).toHaveBeenCalledWith(BLOB, 'AdaLovelace', 'mbp');
    expect(w.emitted('submit')[0]).toEqual([{ username: 'ada', password: 'secret' }, { save: false }]);
  });

  it('falls back to typing when Touch ID fails', async () => {
    signins.useSaved.mockRejectedValue(new Error('Touch ID was cancelled or timed out.'));
    const w = await mountPanel({ blob: BLOB });
    await w.find('[data-test="touch-id"]').trigger('click');
    await flushPromises();
    expect(w.find('[data-test="manual"]').exists()).toBe(true);
    expect(w.text()).toContain('Touch ID was cancelled');
    expect(w.emitted('submit')).toBeUndefined();
  });

  it('forgets the saved sign-in', async () => {
    const w = await mountPanel({ blob: BLOB });
    await w.find('[data-test="forget"]').trigger('click');
    await flushPromises();
    expect(signins.forgetSaved).toHaveBeenCalledWith('mbp');
    expect(w.find('[data-test="manual"]').exists()).toBe(true);
    expect(w.find('[data-test="touch-id"]').exists()).toBe(false);
  });
});
