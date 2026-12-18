// Saved screen sign-ins. The Mac username and password are encrypted in this browser with a key
// that only the user's passkey can produce (WebAuthn PRF, after Touch ID). The relay stores
// ciphertext only. Nothing here touches localStorage.

const INFO = new TextEncoder().encode('fleet screen sign-in v1');

export class VaultError extends Error {
  constructor(code, message) {
    super(message);
    this.code = code; // 'unsupported' | 'cancelled' | 'locked' | 'failed'
  }
}

export const b64url = {
  encode(buf) {
    const bytes = buf instanceof Uint8Array ? buf : new Uint8Array(buf);
    let s = '';
    for (const b of bytes) s += String.fromCharCode(b);
    return btoa(s).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
  },
  decode(str) {
    const s = atob(str.replace(/-/g, '+').replace(/_/g, '/') + '='.repeat((4 - (str.length % 4)) % 4));
    return Uint8Array.from(s, c => c.charCodeAt(0));
  },
};

const random = n => crypto.getRandomValues(new Uint8Array(n));

export function passkeysAvailable() {
  return typeof window !== 'undefined' && !!window.PublicKeyCredential && !!navigator.credentials;
}

// Best guess before trying: browsers that report capabilities say whether PRF works.
export async function prfLikely() {
  if (!passkeysAvailable()) return false;
  try {
    const caps = await PublicKeyCredential.getClientCapabilities?.();
    if (caps && 'extension:prf' in caps) return !!caps['extension:prf'];
  } catch {}
  return true; // unknown: let createPasskey find out
}

function webauthnError(e) {
  if (e instanceof VaultError) return e;
  if (e?.name === 'NotAllowedError' || e?.name === 'AbortError') {
    return new VaultError('cancelled', 'Touch ID was cancelled or timed out.');
  }
  return new VaultError('failed', e?.message || String(e));
}

// Creates the passkey. With a salt, also asks for its secret right away (Safari and Chrome can
// return it at creation), which saves a second Touch ID. Returns { id, secret | null }.
export async function createPasskey(userName, salt) {
  let cred;
  try {
    cred = await navigator.credentials.create({
      publicKey: {
        rp: { id: location.hostname, name: 'fleet' },
        user: { id: random(16), name: userName, displayName: `${userName} (fleet screen sign-in)` },
        challenge: random(32),
        pubKeyCredParams: [{ type: 'public-key', alg: -7 }, { type: 'public-key', alg: -257 }],
        authenticatorSelection: { residentKey: 'preferred', userVerification: 'required' },
        extensions: { prf: salt ? { eval: { first: salt } } : {} },
      },
    });
  } catch (e) {
    throw webauthnError(e);
  }
  const prf = cred?.getClientExtensionResults?.().prf;
  if (!prf?.enabled) {
    throw new VaultError('unsupported', "This browser or passkey can't protect saved sign-ins (no WebAuthn PRF).");
  }
  const first = prf.results?.first;
  return { id: b64url.encode(cred.rawId), secret: first ? new Uint8Array(first) : null };
}

// Touch ID, then the passkey's secret for this salt.
export async function unlock(passkeyId, salt) {
  let assertion;
  try {
    assertion = await navigator.credentials.get({
      publicKey: {
        challenge: random(32),
        rpId: location.hostname,
        allowCredentials: [{ type: 'public-key', id: b64url.decode(passkeyId) }],
        userVerification: 'required',
        extensions: { prf: { eval: { first: salt } } },
      },
    });
  } catch (e) {
    throw webauthnError(e);
  }
  const first = assertion?.getClientExtensionResults?.().prf?.results?.first;
  if (!first) throw new VaultError('unsupported', "This browser didn't return the passkey's secret (no WebAuthn PRF).");
  return new Uint8Array(first);
}

export async function deriveKey(prfOutput, salt) {
  const base = await crypto.subtle.importKey('raw', prfOutput, 'HKDF', false, ['deriveKey']);
  return crypto.subtle.deriveKey(
    { name: 'HKDF', hash: 'SHA-256', salt, info: INFO },
    base,
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt', 'decrypt'],
  );
}

const aadFor = (user, machine) => new TextEncoder().encode(`${user.toLowerCase()}/${machine}`);

export async function seal(creds, key, user, machine) {
  const iv = random(12);
  const ct = await crypto.subtle.encrypt(
    { name: 'AES-GCM', iv, additionalData: aadFor(user, machine) },
    key,
    new TextEncoder().encode(JSON.stringify({ username: creds.username, password: creds.password })),
  );
  return { iv: b64url.encode(iv), ct: b64url.encode(ct) };
}

export async function open(blob, key, user, machine) {
  let plain;
  try {
    plain = await crypto.subtle.decrypt(
      { name: 'AES-GCM', iv: b64url.decode(blob.iv), additionalData: aadFor(user, machine) },
      key,
      b64url.decode(blob.ct),
    );
  } catch {
    throw new VaultError('locked', "The saved sign-in couldn't be opened with this passkey.");
  }
  const { username, password } = JSON.parse(new TextDecoder().decode(plain));
  return { username, password };
}

export const newSalt = () => random(32);

// Encrypt creds for a machine with the passkey's secret for this salt. Returns the blob to store.
export async function sealWithSecret(passkeyId, salt, secret, creds, user, machine) {
  const key = await deriveKey(secret, salt);
  return { passkey: passkeyId, salt: b64url.encode(salt), ...(await seal(creds, key, user, machine)) };
}

// Touch ID first (call this straight from a click), then encrypt.
export async function sealFor(passkeyId, creds, user, machine, salt = newSalt()) {
  const secret = await unlock(passkeyId, salt);
  return sealWithSecret(passkeyId, salt, secret, creds, user, machine);
}

export async function openFrom(blob, user, machine) {
  const salt = b64url.decode(blob.salt);
  const key = await deriveKey(await unlock(blob.passkey, salt), salt);
  return open(blob, key, user, machine);
}
