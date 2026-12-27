import { describe, expect, it, vi } from 'vitest';
import { authState, b64urlToBytes, bytesToB64url, creationOptions, credentialJSON, nextPath, passkeySignIn, passkeyUsed, requestOptions } from './auth.js';

describe('auth helpers', () => {
  it('goes back only to a path on this site after signing in', () => {
    expect(nextPath('?next=%2Fstudio%2F')).toBe('/studio/');
    expect(nextPath('')).toBe('/');
    expect(nextPath('?next=https%3A%2F%2Fevil.example')).toBe('/');
    expect(nextPath('?next=%2F%2Fevil.example')).toBe('/');
    expect(nextPath('?next=%2F%5Cevil.example')).toBe('/');
  });

  it('round-trips base64url', () => {
    const bytes = new Uint8Array([0, 251, 255, 62, 63, 1]);
    expect(bytesToB64url(bytes)).toBe('APv_Pj8B');
    expect([...b64urlToBytes('APv_Pj8B')]).toEqual([...bytes]);
  });

  it('turns the relay options into what the browser API takes', () => {
    const c = creationOptions({ challenge: 'AQI', user: { id: 'AwQ', name: 'x' }, excludeCredentials: [{ id: 'BQ', type: 'public-key' }] });
    expect([...c.challenge]).toEqual([1, 2]);
    expect([...c.user.id]).toEqual([3, 4]);
    expect([...c.excludeCredentials[0].id]).toEqual([5]);
    const r = requestOptions({ challenge: 'AQI', rpId: 'fleet.example' });
    expect([...r.challenge]).toEqual([1, 2]);
    expect(r.allowCredentials).toEqual([]);
  });

  it('sends an assertion as the relay reads it', () => {
    const buf = a => new Uint8Array(a).buffer;
    const j = credentialJSON({ id: 'id1', rawId: buf([1]), type: 'public-key',
      response: { clientDataJSON: buf([2]), authenticatorData: buf([3]), signature: buf([4]), userHandle: buf([5]) } });
    expect(j).toEqual({ id: 'id1', rawId: 'AQ', type: 'public-key', clientExtensionResults: {},
      response: { clientDataJSON: 'Ag', authenticatorData: 'Aw', signature: 'BA', userHandle: 'BQ' } });
  });

  it('puts the HTTP status on a refused call', async () => {
    vi.stubGlobal('fetch', vi.fn(async () => new Response('{"error":"not found"}', { status: 404 })));
    await expect(authState()).rejects.toMatchObject({ status: 404, message: 'not found' });
    vi.unstubAllGlobals();
  });

  it('remembers a passkey sign-in, and forgets it when the relay no longer knows the passkey', async () => {
    const buf = new Uint8Array([1]).buffer;
    const cred = { id: 'AQ', rawId: buf, type: 'public-key', response: { clientDataJSON: buf, authenticatorData: buf, signature: buf } };
    const get = vi.fn(async () => cred);
    vi.stubGlobal('navigator', { credentials: { get } });
    const answers = finish => vi.stubGlobal('fetch', vi.fn(async path => path.endsWith('/begin')
      ? new Response('{"publicKey":{"challenge":"AQI"}}') : finish()));
    const { signal } = new AbortController();
    expect(passkeyUsed()).toBe(false);
    answers(() => new Response('{"name":"Pat"}'));
    expect(await passkeySignIn(signal)).toEqual({ name: 'Pat' });
    expect(get.mock.calls[0][0].signal).toBe(signal);
    expect(passkeyUsed()).toBe(true);
    answers(() => new Response('{}', { status: 502 }));
    await expect(passkeySignIn()).rejects.toMatchObject({ status: 502 });
    expect(passkeyUsed()).toBe(true);
    answers(() => new Response('{}', { status: 401 }));
    await expect(passkeySignIn()).rejects.toMatchObject({ status: 401 });
    expect(passkeyUsed()).toBe(false);
    vi.unstubAllGlobals();
  });
});
