<script setup>
import { onMounted, ref } from 'vue';
import {
  addKey, addPasskey, authState, cancelInvite, invite, listInvites, listKeys, listPeople, removeEmail, removeKey, removePassword,
  removePerson, setEmail, setInviteRole, setPassword, setRole, signOut, unlink,
} from './auth.js';
import AdminAccess from './AdminAccess.vue';
import ListKeys from './ListKeys.vue';
import ConfirmButton from './ConfirmButton.vue';
import VersionFooter from './VersionFooter.vue';
import { navigate } from './nav.js';
import { addsMacs } from './rights.js';
import { onlyTerminals } from './product.js';
import { visible } from './visible.js';
import BrandMark from './BrandMark.vue';

// The people page: your own sign-in methods and SSH keys, and for admins everyone in the fleet and invites.
const terminals = onlyTerminals(); // then there are no SSH keys, and no Fleet to install
const state = ref(null);
const me = ref(null);
const people = ref([]);
const invites = ref([]); // the ones nobody has used yet
const keys = ref([]);
const error = ref('');
const busy = ref(false);
const keyText = ref('');
const keyName = ref('');
const inviteRole = ref(terminals ? 'contributor' : 'member');
const inviteLink = ref('');
const copied = ref(false);
const emailText = ref('');
const emailSent = ref(false);
const currentPassword = ref('');
const newPassword = ref('');
const showPasswords = ref(false);
const passwordSaved = ref(false);

const isAdmin = p => p && (p.role === 'owner' || p.role === 'admin');
const roleName = r => ({ owner: 'Owner', admin: 'Admin', contributor: 'Contributor', member: 'Member' })[r] || r;

async function load() {
  state.value = await authState();
  me.value = state.value.person;
  if (!me.value) return navigate('/signin?next=%2Fpeople');
  if (!terminals) keys.value = await listKeys();
  if (isAdmin(me.value)) [people.value, invites.value] = await Promise.all([listPeople(), listInvites()]);
}

async function run(fn) {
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

onMounted(() => run(load));

const saveEmail = () => run(async () => {
  const r = await setEmail(emailText.value.trim());
  emailSent.value = r.sent;
  emailText.value = '';
  await load();
});
const dropEmail = () => run(async () => {
  await removeEmail();
  emailSent.value = false;
  await load();
});
const savePassword = () => run(async () => {
  passwordSaved.value = false;
  await setPassword(currentPassword.value, newPassword.value);
  currentPassword.value = newPassword.value = '';
  passwordSaved.value = true;
  await load();
});
const dropPassword = () => run(async () => {
  await removePassword();
  await load();
});
const dropLink = what => run(async () => {
  await unlink(what);
  await load();
});
// What else someone signs in with, for the people list.
const waysOf = p => [
  `${p.passkeys} passkey${p.passkeys === 1 ? '' : 's'}`,
  p.github_login && `GitHub ${p.github_login}`,
  p.google && 'Google',
  p.password && 'password',
  p.email && (p.email_verified ? p.email : `${p.email} (not confirmed)`),
].filter(Boolean).join(' · ');
const newPasskey = () => run(async () => {
  await addPasskey();
  await load();
});
const saveKey = () => run(async () => {
  await addKey(keyName.value.trim(), keyText.value.trim());
  keyText.value = keyName.value = '';
  await load();
});
const dropKey = id => run(async () => {
  await removeKey(id);
  await load();
});
const makeInvite = () => run(async () => {
  const r = await invite(inviteRole.value);
  inviteLink.value = window.location.origin + r.link;
  copied.value = false;
  await load();
});
// Either way the list is read again: the invite may have been used since the page was loaded.
const changeInvite = change => run(async () => {
  try {
    await change();
  } finally {
    await load();
  }
});
const changeInviteRole = (id, role) => changeInvite(() => setInviteRole(id, role));
const dropInvite = id => changeInvite(async () => {
  await cancelInvite(id);
  inviteLink.value = ''; // it may be this one's
});
const day = s => new Date(s * 1000).toLocaleString([], { dateStyle: 'medium', timeStyle: 'short' });
async function copyInvite() {
  await navigator.clipboard?.writeText(inviteLink.value);
  copied.value = true;
}
const changeRole = (id, role) => run(async () => {
  await setRole(id, role);
  await load();
});
const remove = id => run(async () => {
  await removePerson(id);
  await load();
});
const leave = () => run(async () => {
  await signOut();
  navigate('/signin?signedout=1'); // so the page doesn't ask for the passkey straight away
});
// Who may remove whom: the owner removes anyone else, an admin removes members and contributors.
const canRemove = p => p.id !== me.value?.id && p.role !== 'owner' && (me.value?.role === 'owner' || p.role !== 'admin');
</script>

<template>
  <div class="flex min-h-screen flex-col bg-(--color-bg)">
    <header class="mx-auto flex w-full max-w-[960px] items-center justify-between px-4 py-4 sm:px-7">
      <a href="/" class="no-underline"><BrandMark /></a>
      <nav class="flex items-center gap-4" aria-label="Main">
        <a v-if="terminals" href="/" class="text-sm text-(--color-muted) no-underline hover:text-(--color-text)">Macs</a>
        <a v-if="!terminals && addsMacs(me?.role)" href="/join" target="_blank" rel="noopener" class="text-sm text-(--color-muted) no-underline hover:text-(--color-text)" data-test="install">Install Fleet</a>
        <button type="button" class="btn" data-test="sign-out" @click="leave">Sign out</button>
      </nav>
    </header>

    <main v-if="me" class="mx-auto w-full max-w-[960px] px-4 pt-4 pb-16 sm:px-7">
      <p v-if="error" role="alert" class="mb-4 rounded-lg border border-(--color-danger)/40 px-3 py-2 text-sm text-(--color-danger)" data-test="error">{{ visible(error) }}</p>

      <h1 class="m-0 mb-1 text-3xl font-semibold tracking-tight">{{ visible(me.name) }}</h1>
      <p class="mt-0 mb-6 text-(--color-muted)" data-test="my-role">{{ roleName(me.role) }} of this {{ terminals ? 'relay' : 'fleet' }}</p>

      <section class="mb-8 rounded-xl border border-(--color-border) bg-(--color-panel) p-5">
        <h2 class="m-0 mb-3 text-base font-semibold">How you sign in</h2>
        <ul class="m-0 mb-3 list-none p-0 text-sm">
          <li data-test="my-passkeys" class="py-1">{{ me.passkeys }} passkey{{ me.passkeys === 1 ? '' : 's' }}</li>
          <li v-if="me.github_login" class="flex items-center justify-between gap-3 py-1" data-test="my-github">
            <span>GitHub: {{ visible(me.github_login) }}</span>
            <ConfirmButton label="Unlink" confirm="Stop signing in with GitHub?" :action="() => dropLink('github')" />
          </li>
          <li v-if="me.google" class="flex items-center justify-between gap-3 py-1" data-test="my-google">
            <span>Google: {{ visible(me.google) }}</span>
            <ConfirmButton label="Unlink" confirm="Stop signing in with Google?" :action="() => dropLink('google')" />
          </li>
        </ul>
        <div class="mb-5 flex flex-wrap gap-2">
          <button v-if="state.passkeys" type="button" class="btn" :disabled="busy" data-test="add-passkey" @click="newPasskey">Add a passkey</button>
          <a v-if="state.github && !me.github_login" href="/auth/github/start?link=1" class="btn">Sign in with GitHub from now on</a>
          <a v-if="state.google && !me.google" href="/auth/google/start?link=1" class="btn" data-test="link-google">Sign in with Google from now on</a>
        </div>

        <h3 class="m-0 mb-1 text-sm font-semibold">Email address</h3>
        <p v-if="me.email" class="mt-0 mb-2 flex items-center justify-between gap-3 text-sm" data-test="my-email">
          <span>{{ visible(me.email) }}
            <span v-if="me.email_verified" class="ml-1 text-xs text-(--color-ok)">confirmed</span>
            <span v-else class="ml-1 text-xs text-(--color-faint)">{{ state.email ? 'not confirmed yet: open the link we sent' : 'not confirmed' }}</span>
          </span>
          <ConfirmButton label="Remove" confirm="Remove this address?" :action="dropEmail" />
        </p>
        <p class="mt-0 mb-2 text-xs text-(--color-muted)">
          A password signs in with it.<template v-if="state.email"> Once you confirm it, you can also ask for a sign-in link by email.</template>
        </p>
        <form class="mb-5 flex flex-wrap gap-2" @submit.prevent="saveEmail">
          <label for="new-email" class="sr-only">{{ me.email ? 'New email address' : 'Email address' }}</label>
          <input id="new-email" v-model="emailText" name="email" type="email" required autocomplete="email" spellcheck="false"
                 :placeholder="me.email ? 'A new address' : 'you@example.com'" class="field min-w-0 flex-1" data-test="email-text">
          <button type="submit" class="btn btn-primary" :disabled="busy" data-test="save-email">{{ me.email ? 'Change' : 'Add' }}</button>
          <p v-if="emailSent" role="status" class="m-0 w-full text-xs text-(--color-ok)" data-test="email-sent">A link to confirm it is on its way. It works once, for 15 minutes.</p>
        </form>

        <h3 class="m-0 mb-1 text-sm font-semibold">Password</h3>
        <p v-if="!me.email" class="m-0 text-sm text-(--color-faint)" data-test="password-needs-email">Add an email address first: a password signs in with it.</p>
        <form v-else class="flex flex-col gap-2" data-test="password-form" @submit.prevent="savePassword">
          <!-- For password managers: which account this password belongs to. -->
          <input type="email" name="username" autocomplete="username" :value="me.email" readonly hidden>
          <label v-if="me.password" for="current-password" class="flex flex-col gap-1 text-sm">Current password
            <input id="current-password" v-model="currentPassword" name="current-password" :type="showPasswords ? 'text' : 'password'" required
                   autocomplete="current-password" class="field" data-test="current-password">
          </label>
          <label for="new-password" class="flex flex-col gap-1 text-sm">{{ me.password ? 'New password' : 'Password' }}
            <input id="new-password" v-model="newPassword" name="new-password" :type="showPasswords ? 'text' : 'password'" required minlength="12"
                   maxlength="256" autocomplete="new-password" aria-describedby="password-rule" class="field" data-test="new-password">
          </label>
          <p id="password-rule" class="m-0 text-xs text-(--color-muted)">At least 12 characters.<template v-if="me.password"> Changing it signs you out everywhere else.</template></p>
          <div class="flex flex-wrap items-center gap-2">
            <button type="submit" class="btn btn-primary" :disabled="busy" data-test="save-password">{{ me.password ? 'Change password' : 'Set password' }}</button>
            <button type="button" class="btn" :aria-pressed="showPasswords" @click="showPasswords = !showPasswords">{{ showPasswords ? 'Hide' : 'Show' }}</button>
            <ConfirmButton v-if="me.password" label="Remove password" confirm="Stop signing in with a password?" :action="dropPassword" />
            <span v-if="passwordSaved" role="status" class="text-xs text-(--color-ok)" data-test="password-saved">Saved.</span>
          </div>
        </form>
      </section>

      <section v-if="!terminals" class="mb-8 rounded-xl border border-(--color-border) bg-(--color-panel) p-5">
        <h2 class="m-0 mb-1 text-base font-semibold">Your SSH keys</h2>
        <p class="mt-0 mb-3 text-sm text-(--color-muted)">
          These keys reach the Macs you're allowed to use, through the relay's <code class="font-mono">admin</code> login.
        </p>
        <ul class="m-0 mb-3 list-none p-0">
          <li v-for="k in keys" :key="k.id" class="flex items-center justify-between gap-3 border-b border-(--color-border) py-2 text-sm" data-test="key">
            <span>{{ visible(k.name) }} <span class="ml-2 font-mono text-xs text-(--color-faint)">{{ k.key.slice(0, 32) }}…</span></span>
            <ConfirmButton label="Remove" confirm="Remove this key?" :action="() => dropKey(k.id)" />
          </li>
          <li v-if="!keys.length" class="text-sm text-(--color-faint)">No keys yet.</li>
        </ul>
        <form class="flex flex-col gap-2" data-test="key-form" @submit.prevent="saveKey">
          <textarea v-model="keyText" required rows="2" spellcheck="false" placeholder="ssh-ed25519 AAAA… you@laptop" class="field font-mono text-xs" data-test="key-text" />
          <div class="flex gap-2">
            <input v-model="keyName" maxlength="64" placeholder="Name (optional)" class="field flex-1">
            <button type="submit" class="btn btn-primary" :disabled="busy" data-test="add-key">Add key</button>
          </div>
        </form>
      </section>

      <ListKeys v-if="terminals" />

      <AdminAccess v-if="isAdmin(me) && !terminals" />

      <section v-if="isAdmin(me)" class="rounded-xl border border-(--color-border) bg-(--color-panel) p-5" data-test="people">
        <h2 class="m-0 mb-1 text-base font-semibold">{{ terminals ? 'People here' : 'People in this fleet' }}</h2>
        <p class="mt-0 mb-3 text-sm text-(--color-muted)">
          No role lets anyone use a Mac: its own owner does, {{ terminals ? 'under “Who can use it”' : "in the Mac's details" }}. Someone who owns Macs can't be removed
          until they give them away, or an admin removes the Macs.
        </p>
        <table class="mb-4 w-full border-collapse text-sm">
          <tbody>
            <tr v-for="p in people" :key="p.id" class="border-b border-(--color-border)" data-test="person">
              <td class="py-2 pr-3">{{ visible(p.name) }}<span v-if="p.id === me.id" class="ml-2 text-xs text-(--color-faint)">you</span></td>
              <td class="py-2 pr-3">
                <select v-if="me.role === 'owner' && p.role !== 'owner'" :value="p.role" class="field py-1 text-xs" data-test="role"
                        @change="e => changeRole(p.id, e.target.value)">
                  <option value="admin">Admin</option>
                  <option value="contributor">Contributor</option>
                  <option value="member">Member</option>
                </select>
                <span v-else>{{ roleName(p.role) }}</span>
              </td>
              <td class="py-2 pr-3 text-xs text-(--color-muted)" data-test="ways">{{ visible(waysOf(p)) }}</td>
              <td class="py-2 text-right">
                <ConfirmButton v-if="canRemove(p)" label="Remove" confirm="Remove them?" :action="() => remove(p.id)" />
              </td>
            </tr>
          </tbody>
        </table>
        <div class="flex flex-wrap items-center gap-2">
          <select v-model="inviteRole" class="field max-w-full py-1 text-xs" data-test="invite-role">
            <option value="member">Member: uses the Macs their owners allow</option>
            <option value="contributor">Contributor: also adds Macs of their own</option>
            <option value="admin">Admin: also manages people, and {{ terminals ? 'removes' : 'updates and removes' }} any Mac</option>
          </select>
          <button type="button" class="btn btn-primary" :disabled="busy" data-test="invite" @click="makeInvite">Invite someone</button>
        </div>
        <div v-if="inviteLink" class="mt-3 flex flex-wrap items-center gap-2">
          <code class="rounded-md bg-(--color-bg) px-2 py-1 font-mono text-xs break-all" data-test="invite-link">{{ inviteLink }}</code>
          <button type="button" class="btn" @click="copyInvite">{{ copied ? 'Copied' : 'Copy' }}</button>
          <p class="m-0 w-full text-xs text-(--color-faint)">Works once, for 7 days. Send it to them yourself.</p>
        </div>
        <template v-if="invites.length">
          <h3 class="mt-5 mb-1 text-sm font-semibold">Unused invites</h3>
          <p class="mt-0 mb-2 text-xs text-(--color-muted)">Changing the role keeps the same link. Deleting the invite stops its link working.</p>
          <ul class="m-0 list-none p-0 text-sm">
            <li v-for="i in invites" :key="i.id" class="flex flex-wrap items-center gap-x-3 gap-y-2 border-b border-(--color-border) py-2" data-test="unused-invite">
              <select :value="i.role" class="field py-1 text-xs" :disabled="busy" :aria-label="`Role for the invite that expires ${day(i.expires)}`"
                      data-test="unused-role" @change="e => changeInviteRole(i.id, e.target.value)">
                <option value="admin">Admin</option>
                <option value="contributor">Contributor</option>
                <option value="member">Member</option>
              </select>
              <span class="flex-1 text-xs text-(--color-muted)">Made by {{ visible(i.by) }} · expires {{ day(i.expires) }}</span>
              <ConfirmButton label="Delete invite" confirm="Delete it? Its link stops working." :action="() => dropInvite(i.id)" />
            </li>
          </ul>
        </template>
      </section>
    </main>
    <VersionFooter />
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
</style>
