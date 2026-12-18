// Saving and using screen sign-ins: the relay store (vaultApi) plus passkey crypto (vault.js).
// Safari only allows a passkey prompt as the direct result of a click, so every function that
// shows Touch ID makes navigator.credentials its first await; data it needs is fetched beforehand.
import { vaultApi } from './api.js';
import { createPasskey, newSalt, openFrom, prfLikely, sealFor, sealWithSecret, VaultError } from './vault.js';

// What the sign-in panel can offer for this machine, plus the saved blob (fetched ahead of the click).
export async function signInOptions(user, machine) {
  if (!user) return { canSave: false, blob: null, reason: 'Not signed in to fleet.' };
  const [state, prf] = await Promise.all([vaultApi.state().catch(() => null), prfLikely()]);
  if (!state) return { canSave: false, blob: null, reason: 'Saved sign-ins are unavailable.' };
  const blob = state.saved?.[machine] ? await vaultApi.get(machine).catch(() => null) : null;
  return { canSave: prf, blob, reason: prf ? '' : "This browser can't protect a saved sign-in with a passkey." };
}

// From a click: Touch ID, then the decrypted { username, password }.
export async function useSaved(blob, user, machine) {
  if (!blob) throw new VaultError('locked', 'Nothing is saved for this Mac.');
  return openFrom(blob, user, machine);
}

// Fetch ahead of the save click.
export const saveState = () => vaultApi.state();

// From a click: encrypt and store creds that just worked. Returns null when saved, or a function to
// call from a second click when the browser couldn't return the new passkey's secret at creation.
export async function saveSignIn(user, machine, creds, state) {
  const salt = newSalt();
  const existing = state?.passkey?.id;
  if (existing) {
    await vaultApi.put(machine, await sealFor(existing, creds, user, machine, salt));
    return null;
  }
  const { id, secret } = await createPasskey(user, salt);
  await vaultApi.registerPasskey(id);
  if (secret) {
    await vaultApi.put(machine, await sealWithSecret(id, salt, secret, creds, user, machine));
    return null;
  }
  return async () => { await vaultApi.put(machine, await sealFor(id, creds, user, machine, salt)); };
}

export const forgetSaved = machine => vaultApi.forget(machine);
