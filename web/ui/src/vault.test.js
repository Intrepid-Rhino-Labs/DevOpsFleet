import { afterEach, describe, expect, it, vi } from 'vitest';
import { b64url, createPasskey, deriveKey, open, openFrom, seal, sealFor, VaultError } from './vault.js';

const prf = n => new Uint8Array(32).fill(n);
const creds = { username: 'ada', password: 'hunter2 ünïcode' };

describe('vault crypto', () => {
  it('base64url round trip', () => {
    const bytes = Uint8Array.from([0, 250, 251, 252, 253, 254, 255, 62, 63]);
    expect(b64url.decode(b64url.encode(bytes))).toEqual(bytes);
    expect(b64url.encode(bytes)).not.toMatch(/[+/=]/);
  });

  it('seals and opens with the same PRF output, user and machine', async () => {
    const salt = new Uint8Array(32).fill(9);
    const key = await deriveKey(prf(1), salt);
    const blob = await seal(creds, key, 'AdaLovelace', 'mbp');
    expect(blob.ct).not.toContain('hunter2');
    expect(await open(blob, key, 'adalovelace', 'mbp')).toEqual(creds);
  });

  it('fails with another PRF output, machine or user', async () => {
    const salt = new Uint8Array(32).fill(9);
    const key = await deriveKey(prf(1), salt);
    const blob = await seal(creds, key, 'AdaLovelace', 'mbp');
    await expect(open(blob, await deriveKey(prf(2), salt), 'AdaLovelace', 'mbp')).rejects.toMatchObject({ code: 'locked' });
    await expect(open(blob, key, 'AdaLovelace', 'other-mac')).rejects.toMatchObject({ code: 'locked' });
    await expect(open(blob, key, 'someoneElse', 'mbp')).rejects.toMatchObject({ code: 'locked' });
  });
});

describe('vault with passkeys (navigator.credentials mocked)', () => {
  afterEach(() => vi.unstubAllGlobals());

  function fakeCredentials({ prfEnabled = true, secret = prf(7), fail, secretAtCreate } = {}) {
    const calls = [];
    vi.stubGlobal('PublicKeyCredential', class {});
    Object.defineProperty(navigator, 'credentials', {
      configurable: true,
      value: {
        async create(opts) {
          calls.push(['create', opts]);
          const results = secretAtCreate ? { first: secretAtCreate.buffer } : undefined;
          return { rawId: Uint8Array.from([1, 2, 3]).buffer, getClientExtensionResults: () => ({ prf: { enabled: prfEnabled, results } }) };
        },
        async get(opts) {
          calls.push(['get', opts]);
          if (fail) throw Object.assign(new Error('no'), { name: fail });
          return { getClientExtensionResults: () => (prfEnabled ? { prf: { results: { first: secret.buffer } } } : {}) };
        },
      },
    });
    return calls;
  }

  it('creates a PRF passkey that requires user verification', async () => {
    const calls = fakeCredentials();
    expect(await createPasskey('AdaLovelace')).toEqual({ id: b64url.encode(Uint8Array.from([1, 2, 3])), secret: null });
    const pk = calls[0][1].publicKey;
    expect(pk.authenticatorSelection.userVerification).toBe('required');
    expect(pk.extensions).toEqual({ prf: {} });
    expect(pk.rp.id).toBe(location.hostname);
  });

  it('asks for the secret at creation when given a salt', async () => {
    const calls = fakeCredentials({ secretAtCreate: prf(5) });
    const salt = new Uint8Array(32).fill(3);
    const { secret } = await createPasskey('AdaLovelace', salt);
    expect(secret).toEqual(prf(5));
    expect(calls[0][1].publicKey.extensions.prf.eval.first).toBe(salt);
  });

  it('refuses a passkey without PRF', async () => {
    fakeCredentials({ prfEnabled: false });
    await expect(createPasskey('AdaLovelace')).rejects.toMatchObject({ code: 'unsupported' });
  });

  it('sealFor then openFrom round-trips through Touch ID with a fresh salt', async () => {
    const calls = fakeCredentials();
    const blob = await sealFor('AQID', creds, 'AdaLovelace', 'mbp');
    expect(Object.keys(blob).sort()).toEqual(['ct', 'iv', 'passkey', 'salt']);
    expect(b64url.decode(blob.salt)).toHaveLength(32);
    expect(await openFrom(blob, 'AdaLovelace', 'mbp')).toEqual(creds);
    const gets = calls.filter(c => c[0] === 'get').map(c => c[1].publicKey);
    expect(gets.every(g => g.userVerification === 'required')).toBe(true);
    expect(b64url.encode(gets[0].extensions.prf.eval.first)).toBe(blob.salt);
  });

  it('reports a cancelled Touch ID', async () => {
    fakeCredentials({ fail: 'NotAllowedError' });
    const err = await openFrom({ passkey: 'AQID', salt: b64url.encode(new Uint8Array(32)), iv: 'AAAAAAAAAAAAAAAA', ct: 'AA' }, 'u', 'm').catch(e => e);
    expect(err).toBeInstanceOf(VaultError);
    expect(err.code).toBe('cancelled');
  });
});
