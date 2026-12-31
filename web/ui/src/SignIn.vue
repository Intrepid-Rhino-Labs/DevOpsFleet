<script setup>
import { computed, onBeforeUnmount, onMounted, ref } from 'vue';
import { acceptInvite, addPasskey, authState, claimSetup, emailLink, nextPath, passkeySignIn, passkeyUsed, passwordSignIn, useEmailLink } from './auth.js';
import { navigate } from './nav.js';
import { onlyTerminals } from './product.js';
import { visible } from './visible.js';
import BrandMark from './BrandMark.vue';

// The pages before the dashboard: sign in, first-time setup (the owner, with the code from the relay's
// install), accepting an invite, and the page an emailed link opens. After setup or an invite, the new
// person adds a way to sign in again.
const props = defineProps({ mode: { type: String, default: 'signin' } }); // signin | setup | invite | email

const terminals = onlyTerminals();
const group = terminals ? 'relay' : 'fleet'; // what people are in
const state = ref(null);
const query = new URLSearchParams(window.location.search);
const error = ref(query.get('signin') || '');
const busy = ref(false);
const code = ref('');
const name = ref('');
const joined = ref(null); // the person, once setup or the invite is done
const added = ref(false);
const token = window.location.hash.slice(1);
const email = ref('');
const password = ref('');
const showPassword = ref(false);
const emailInput = ref(null);
const linkSent = ref(false);
const confirmed = ref(false); // an emailed link confirmed an address
const showOthers = ref(!!error.value); // a failed GitHub or Google sign-in comes back to where it started
const passkeys = computed(() => !!state.value?.passkeys && !!window.PublicKeyCredential);
const hasOthers = computed(() => !!(state.value?.passwords || state.value?.google || state.value?.github));

onMounted(async () => {
  if (props.mode === 'email') {
    // The token is in the fragment, so it never reached a server log; take it out of the address bar too.
    history.replaceState(null, '', window.location.pathname);
    return run(async () => {
      if (!token) throw new Error('This link is incomplete; ask for a new one.');
      const r = await useEmailLink(token);
      if (r.kind === 'signin') navigate('/');
      else confirmed.value = true;
    });
  }
  try {
    state.value = await authState();
  } catch (e) {
    error.value = `Couldn't reach the relay (${e.message}).`;
    return;
  }
  if (props.mode !== 'signin') return;
  if (state.value.person) return navigate(nextPath());
  // Not after signing out, which would undo it, nor over the reason another sign-in failed.
  if (passkeys.value && !state.value.setup && !error.value && !query.has('signedout') && passkeyUsed()) askWhenFocused();
});
onBeforeUnmount(stopAsking);

const title = computed(() => ({
  setup: terminals ? 'Set up this relay' : 'Set up your fleet', invite: terminals ? 'Accept your invitation' : 'Join this fleet', email: 'Signing in',
})[props.mode] || (terminals ? 'Sign in' : 'Sign in to your fleet'));

// The passkey prompt the page opens by itself. Browsers refuse one in a page without focus (a restored or
// background tab), so it waits for that. Any other way in takes over from it.
let asking = null;
function askWhenFocused() {
  asking = new AbortController();
  if (document.hasFocus()) askForPasskey();
  else window.addEventListener('focus', askForPasskey, { once: true, signal: asking.signal });
}
function stopAsking() {
  asking?.abort();
  asking = null;
}
async function askForPasskey() {
  const { signal } = asking;
  try {
    await passkeySignIn(signal);
    if (!signal.aborted) navigate(nextPath());
  } catch (e) {
    // Dismissed, or the browser wants a click first: the button is there for both.
    if (!signal.aborted && e.name !== 'NotAllowedError') error.value = e.message;
  }
}

async function run(fn) {
  stopAsking();
  busy.value = true;
  error.value = '';
  try {
    await fn();
  } catch (e) {
    error.value = e.name === 'NotAllowedError' ? 'The passkey request was cancelled.' : e.message;
  } finally {
    busy.value = false;
  }
}

const withPasskey = () => run(async () => {
  await passkeySignIn();
  navigate(nextPath());
});
const withPassword = () => run(async () => {
  await passwordSignIn(email.value.trim(), password.value);
  navigate(nextPath());
});
// The same address field asks for a link instead, for anyone without a password or who forgot it.
const sendLink = () => run(async () => {
  if (!emailInput.value.reportValidity()) return;
  await emailLink(email.value.trim());
  linkSent.value = true;
});
const submitSetup = () => run(async () => (joined.value = await claimSetup(code.value.trim(), name.value.trim())));
const submitInvite = () => run(async () => (joined.value = await acceptInvite(token, name.value.trim())));
const newPasskey = () => run(async () => {
  await addPasskey();
  added.value = true;
});
</script>

<template>
  <div class="grid min-h-screen place-items-center bg-(--color-bg) px-4">
    <main class="w-full max-w-sm rounded-xl border border-(--color-border) bg-(--color-panel) p-6">
      <p class="m-0 mb-4"><BrandMark /></p>
      <h1 class="m-0 mb-4 text-xl font-semibold tracking-tight" data-test="title">{{ title }}</h1>

      <p v-if="error" role="alert" class="mb-4 rounded-lg border border-(--color-danger)/40 px-3 py-2 text-sm text-(--color-danger)" data-test="error">{{ visible(error) }}</p>

      <template v-if="joined">
        <p class="mt-0 text-(--color-muted)" data-test="joined">
          Welcome, {{ visible(joined.name) }}. Add a way to sign in next time{{ state?.passkeys ? '' : ' (passkeys need the relay on a DNS name)' }}.
        </p>
        <div class="flex flex-col gap-2">
          <button v-if="state?.passkeys && !added" type="button" class="btn btn-primary justify-center py-2" :disabled="busy" data-test="add-passkey" @click="newPasskey">Add a passkey</button>
          <p v-if="added" class="m-0 text-sm text-(--color-ok)" data-test="passkey-added">Passkey added.</p>
          <a v-if="state?.github" href="/auth/github/start?link=1" class="btn justify-center py-2" data-test="link-github">Sign in with GitHub from now on</a>
          <a v-if="state?.google" href="/auth/google/start?link=1" class="btn justify-center py-2" data-test="link-google">Sign in with Google from now on</a>
          <a href="/people" class="btn justify-center py-2" data-test="more-ways">Use an email address or password</a>
          <a href="/" class="btn justify-center py-2" data-test="continue">{{ terminals ? 'Go to your Macs' : 'Go to your machines' }}</a>
        </div>
      </template>

      <form v-else-if="mode === 'setup'" class="flex flex-col gap-3" @submit.prevent="submitSetup">
        <p class="m-0 text-sm text-(--color-muted)">
          Enter the code the relay's install printed. On the relay, <code class="font-mono">sudo -u fleet-relay fleet-relay setup-code</code> prints a new one.
        </p>
        <label class="flex flex-col gap-1 text-sm">Setup code
          <input v-model="code" required autocomplete="off" spellcheck="false" class="field font-mono" data-test="code">
        </label>
        <label class="flex flex-col gap-1 text-sm">Your name
          <input v-model="name" required maxlength="64" autocomplete="name" class="field" data-test="name">
        </label>
        <button type="submit" class="btn btn-primary justify-center py-2" :disabled="busy" data-test="submit">Become the owner</button>
      </form>

      <form v-else-if="mode === 'invite'" class="flex flex-col gap-3" @submit.prevent="submitInvite">
        <p v-if="!token" class="m-0 text-sm text-(--color-danger)">This invite link is incomplete; ask for a new one.</p>
        <label class="flex flex-col gap-1 text-sm">Your name
          <input v-model="name" required maxlength="64" autocomplete="name" class="field" data-test="name">
        </label>
        <button type="submit" class="btn btn-primary justify-center py-2" :disabled="busy || !token" data-test="submit">Join</button>
      </form>

      <div v-else-if="mode === 'email'" class="flex flex-col gap-3">
        <p v-if="confirmed" class="m-0 text-sm text-(--color-ok)" data-test="confirmed">Your email address is confirmed. Sign-in links will go there.</p>
        <p v-else-if="!error" class="m-0 text-sm text-(--color-muted)">One moment…</p>
        <a href="/signin" class="btn justify-center py-2">{{ confirmed ? 'Continue' : 'Back to sign in' }}</a>
      </div>

      <div v-else-if="state" class="flex flex-col gap-2">
        <button v-if="passkeys" type="button" class="btn btn-primary justify-center py-2" :disabled="busy" data-test="passkey" @click="withPasskey">Sign in with a passkey</button>
        <button v-if="passkeys && hasOthers" type="button" aria-controls="other-methods" :aria-expanded="showOthers"
                class="cursor-pointer self-center p-1.5 text-sm text-(--color-muted) underline underline-offset-4 hover:text-(--color-text)"
                data-test="other-methods" @click="showOthers = !showOthers">Other methods</button>
        <div v-if="hasOthers" v-show="showOthers || !passkeys" id="other-methods" class="flex flex-col gap-2">
          <form v-if="state.passwords" :class="{ 'mt-2 border-t border-(--color-border) pt-4': passkeys }" class="flex flex-col gap-3" data-test="password-form" @submit.prevent="withPassword">
            <label for="email" class="flex flex-col gap-1 text-sm">Email address
              <input id="email" ref="emailInput" v-model="email" name="email" type="email" required autocomplete="username" spellcheck="false"
                     enterkeyhint="next" class="field" data-test="email">
            </label>
            <label for="current-password" class="flex flex-col gap-1 text-sm">Password
              <span class="flex gap-2">
                <input id="current-password" v-model="password" name="password" :type="showPassword ? 'text' : 'password'" required
                       autocomplete="current-password" enterkeyhint="done" class="field min-w-0 flex-1" data-test="password">
                <button type="button" class="btn" :aria-pressed="showPassword" data-test="show-password" @click="showPassword = !showPassword">{{ showPassword ? 'Hide' : 'Show' }}</button>
              </span>
            </label>
            <button type="submit" class="btn btn-primary justify-center py-2" :disabled="busy" data-test="password-submit">Sign in</button>
            <template v-if="state.email">
              <button type="button" class="btn justify-center py-2" :disabled="busy" data-test="send-link" @click="sendLink">Email me a sign-in link instead</button>
              <p v-if="linkSent" role="status" class="m-0 text-sm text-(--color-ok)" data-test="link-sent">
                If that address is confirmed for someone in this {{ group }}, a link is on its way. It works once, for 15 minutes.
              </p>
            </template>
          </form>
          <a v-if="state.google" href="/auth/google/start" class="btn justify-center py-2" data-test="google">Sign in with Google</a>
          <a v-if="state.github" :href="`/auth/github/start`" class="btn justify-center py-2" data-test="github">Sign in with GitHub</a>
        </div>
        <p v-if="state.setup" class="m-0 mt-2 text-sm text-(--color-muted)" data-test="needs-setup">
          No one has set up this {{ group }} yet. <a href="/setup" class="text-(--color-accent)">Set it up</a> with the code from the install.
        </p>
        <p v-else class="m-0 mt-2 text-xs text-(--color-faint)">New here? Ask {{ terminals ? 'whoever runs this relay' : 'someone in this fleet' }} for an invite link.</p>
      </div>
    </main>
  </div>
</template>

<style scoped>
.field {
  border: 1px solid var(--color-border-strong);
  border-radius: 0.5rem;
  background: var(--color-bg);
  color: var(--color-text);
  padding: 0.4rem 0.6rem;
  font-size: 0.875rem;
}
.field:focus {
  outline: 2px solid var(--color-accent);
  outline-offset: -1px;
}
</style>
