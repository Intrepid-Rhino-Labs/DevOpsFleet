<script setup>
import { computed, onMounted, ref, useId } from 'vue';
import { DURATIONS, allowAddress, getAdminAccess, removeAddress } from './adminAccess.js';
import ConfirmButton from './ConfirmButton.vue';
import { visible } from './visible.js';

// Admin SSH to the relay's host: which addresses may reach it. Shown to admins, and only when the host
// hands the relay this list (fleet-relay-firewall). Allowing one takes your passkey.
const info = ref(null);
const error = ref('');
const busy = ref(false);
const dialog = ref(null);
const choice = ref('you'); // 'you', a Mac's id, or 'other'
const typed = ref('');
const label = ref('');
const duration = ref('1h');
const titleId = useId();

const load = async () => { info.value = await getAdminAccess(); };
onMounted(() => load().catch(e => { error.value = e.message; }));

const target = computed(() => {
  if (choice.value === 'you') return info.value?.you || '';
  if (choice.value === 'other') return typed.value.trim();
  return info.value?.macs?.find(m => m.id === choice.value)?.ip || '';
});

function open() {
  error.value = '';
  choice.value = 'you';
  typed.value = '';
  label.value = '';
  duration.value = '1h';
  dialog.value?.showModal();
}

async function allow() {
  busy.value = true;
  error.value = '';
  try {
    const mac = info.value.macs?.find(m => m.id === choice.value);
    await allowAddress({ ip: target.value, label: label.value.trim() || mac?.label || '', duration: duration.value });
    dialog.value?.close();
    await load();
  } catch (e) {
    error.value = e.name === 'NotAllowedError' ? 'The passkey request was cancelled.' : e.message;
  } finally {
    busy.value = false;
  }
}

async function remove(ip) {
  error.value = '';
  try {
    await removeAddress(ip);
    await load();
  } catch (e) {
    error.value = e.message;
  }
}

const when = s => new Date(s).toLocaleString([], { dateStyle: 'medium', timeStyle: 'short' });
</script>

<template>
  <section v-if="info?.enabled" class="mb-8 rounded-xl border border-(--color-border) bg-(--color-panel) p-5" data-test="admin-access">
    <h2 class="m-0 mb-1 text-base font-semibold">Admin SSH to this relay</h2>
    <p class="mt-0 mb-3 text-sm text-(--color-muted)">
      The relay server's own login (port {{ info.port }}), used to release Fleet and install the relay, answers only
      these addresses.
    </p>
    <p class="mt-0 mb-3 flex flex-wrap items-center gap-2 text-sm" data-test="you">
      <span>Your address <span class="font-mono">{{ info.you }}</span>
        {{ info.you_allowed ? 'is allowed.' : "isn't allowed." }}</span>
      <button type="button" class="btn btn-primary" data-test="allow" @click="open">Allow an address…</button>
    </p>
    <p v-if="error && !dialog?.open" role="alert" class="mb-3 text-sm text-(--color-danger)" data-test="access-error">{{ visible(error) }}</p>
    <ul class="m-0 list-none p-0 text-sm">
      <li v-for="e in info.entries" :key="(e.host ? 'h' : 'w') + e.ip" class="flex flex-wrap items-center gap-x-3 gap-y-1 border-b border-(--color-border) py-2" data-test="entry">
        <span class="font-mono">{{ e.ip }}</span>
        <span v-if="e.label" class="text-(--color-muted)">{{ visible(e.label) }}</span>
        <span class="flex-1 text-xs text-(--color-faint)">
          {{ e.host ? 'Set on the server' : `Allowed by ${visible(e.by)}` }} ·
          {{ e.expires ? `until ${when(e.expires)}` : 'always' }}
        </span>
        <ConfirmButton v-if="!e.host" label="Remove" confirm="Stop allowing it?" :action="() => remove(e.ip)" />
      </li>
    </ul>

    <dialog ref="dialog" :aria-labelledby="titleId" class="access-dialog w-[min(28rem,calc(100vw-2rem))] rounded-xl border border-(--color-border-strong) bg-(--color-panel) p-5 text-(--color-text)">
      <h1 :id="titleId" class="m-0 mb-3 text-base font-semibold">Allow an address</h1>
      <form class="flex flex-col gap-4" @submit.prevent="allow">
        <fieldset class="m-0 flex flex-col gap-1.5 border-0 p-0">
          <legend class="mb-1.5 p-0 text-sm font-medium">Address</legend>
          <label class="flex items-center gap-2 text-sm">
            <input v-model="choice" type="radio" name="addr" value="you" autofocus>
            Yours, <span class="font-mono">{{ info.you }}</span>
          </label>
          <label v-for="m in info.macs" :key="m.id" class="flex items-center gap-2 text-sm">
            <input v-model="choice" type="radio" name="addr" :value="m.id">
            {{ visible(m.label || m.id) }}, <span class="font-mono">{{ m.ip }}</span>
          </label>
          <label class="flex items-center gap-2 text-sm">
            <input v-model="choice" type="radio" name="addr" value="other">
            Another
          </label>
          <input v-if="choice === 'other'" v-model="typed" required inputmode="decimal" autocomplete="off" spellcheck="false"
                 aria-label="Another address" placeholder="203.0.113.7" class="field ml-6 font-mono" data-test="typed">
        </fieldset>
        <fieldset class="m-0 flex flex-wrap gap-x-4 gap-y-1.5 border-0 p-0">
          <legend class="mb-1.5 p-0 text-sm font-medium">For</legend>
          <label v-for="d in DURATIONS" :key="d.value" class="flex items-center gap-2 text-sm">
            <input v-model="duration" type="radio" name="duration" :value="d.value" :data-test="`for-${d.value}`">
            {{ d.label }}
          </label>
        </fieldset>
        <label class="flex flex-col gap-1 text-sm">
          Note <span class="text-xs text-(--color-faint)">optional, such as where you are</span>
          <input v-model="label" maxlength="60" class="field" data-test="label">
        </label>
        <p v-if="error" role="alert" class="m-0 text-sm text-(--color-danger)" data-test="dialog-error">{{ visible(error) }}</p>
        <div class="flex justify-end gap-2">
          <button type="button" class="btn" @click="dialog?.close()">Cancel</button>
          <button type="submit" class="btn btn-primary" :disabled="busy || !target" data-test="confirm">
            {{ busy ? 'Waiting for your passkey…' : 'Allow with passkey' }}
          </button>
        </div>
      </form>
    </dialog>
  </section>
</template>

<style scoped>
.access-dialog {
  accent-color: var(--color-accent);
}
.access-dialog:modal {
  overscroll-behavior: contain;
}
.access-dialog::backdrop {
  background: rgb(0 0 0 / 0.55);
  overflow: hidden;
  overscroll-behavior: contain;
}
.field {
  border: 1px solid var(--color-border-strong);
  border-radius: 0.5rem;
  background: var(--color-bg);
  color: var(--color-text);
  padding: 0.4rem 0.6rem;
  font-size: 0.875rem;
}
</style>
