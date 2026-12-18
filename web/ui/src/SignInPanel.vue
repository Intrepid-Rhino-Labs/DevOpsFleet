<script setup>
import { onMounted, ref } from 'vue';
import { forgetSaved, signInOptions, useSaved } from './signins.js';

// macOS sign-in for the screen viewer. Deliberately not a <form>, with fields password managers
// are told to skip, and cleared as soon as they're sent: saving is offered here instead,
// encrypted with the user's passkey.
const props = defineProps({
  machine: { type: String, required: true },
  label: String,
  consoleUser: String,
  user: String, // GitHub login; empty when unknown
  error: String,
});
const emit = defineEmits(['submit']);

const opts = ref({ canSave: false, blob: null, reason: '' });
const manual = ref(true);
const save = ref(false);
const busy = ref(false);
const note = ref('');
const nameEl = ref(null);
const passEl = ref(null);

onMounted(async () => {
  opts.value = await signInOptions(props.user, props.machine).catch(() => opts.value);
  manual.value = !opts.value.blob;
});

function sendTyped() {
  const username = nameEl.value.value;
  const password = passEl.value.value;
  if (!username || !password) return;
  nameEl.value.value = '';
  passEl.value.value = '';
  emit('submit', { username, password }, { save: save.value && opts.value.canSave });
}

async function touchId() {
  busy.value = true;
  note.value = '';
  try {
    emit('submit', await useSaved(opts.value.blob, props.user, props.machine), { save: false });
  } catch (e) {
    note.value = e.message;
    manual.value = true;
  } finally {
    busy.value = false;
  }
}

async function forget() {
  await forgetSaved(props.machine).catch(() => {});
  opts.value = { ...opts.value, blob: null };
  manual.value = true;
  note.value = 'Saved sign-in forgotten.';
}

defineExpose({ opts, manual });
</script>

<template>
  <div data-test="credentials" role="dialog" aria-label="Sign in to the Mac"
       class="absolute top-1/2 left-1/2 w-80 -translate-1/2 rounded-xl border border-(--color-border-strong) bg-(--color-panel-2) p-5 shadow-2xl">
    <h2 class="m-0 mb-1 text-base font-semibold">Sign in to {{ label || machine }}</h2>
    <p class="m-0 mb-4 text-xs text-(--color-muted)">
      Use a macOS account on that Mac. You'll see whoever is logged in there{{ consoleUser ? ` (${consoleUser})` : '' }}.
    </p>

    <template v-if="opts.blob && !manual">
      <button type="button" class="btn btn-primary w-full justify-center py-1.5" :disabled="busy" data-test="touch-id" @click="touchId">
        {{ busy ? 'Waiting for Touch ID…' : 'Sign in with Touch ID' }}
      </button>
      <div class="mt-3 flex justify-between text-xs">
        <button type="button" class="cursor-pointer text-(--color-muted) hover:text-(--color-text)" data-test="use-other" @click="manual = true">Use another account</button>
        <button type="button" class="cursor-pointer text-(--color-muted) hover:text-(--color-danger)" data-test="forget" @click="forget">Forget saved sign-in</button>
      </div>
    </template>

    <div v-else data-test="manual" @keydown.enter.prevent="sendTyped">
      <label class="mb-3 block text-xs text-(--color-muted)">Username
        <input ref="nameEl" name="fleet-mac-account" type="text" autocomplete="off" autocapitalize="off" spellcheck="false"
               data-1p-ignore data-lpignore="true" data-bwignore data-form-type="other"
               class="mt-1 block w-full rounded-md border border-(--color-border-strong) bg-(--color-bg) px-2.5 py-1.5 text-sm text-(--color-text)">
      </label>
      <label class="mb-3 block text-xs text-(--color-muted)">Password
        <input ref="passEl" name="fleet-mac-secret" type="password" autocomplete="off"
               data-1p-ignore data-lpignore="true" data-bwignore data-form-type="other"
               class="mt-1 block w-full rounded-md border border-(--color-border-strong) bg-(--color-bg) px-2.5 py-1.5 text-sm text-(--color-text)">
      </label>
      <label v-if="opts.canSave" class="mb-3 flex items-center gap-2 text-xs text-(--color-muted)">
        <input v-model="save" type="checkbox" data-test="save">
        Save for next time (Touch ID)
      </label>
      <p v-else-if="opts.reason && user" class="m-0 mb-3 text-xs text-(--color-faint)">{{ opts.reason }}</p>
      <button type="button" class="btn btn-primary w-full justify-center py-1.5" data-test="connect" @click="sendTyped">Connect</button>
      <button v-if="opts.blob" type="button" class="mt-3 cursor-pointer text-xs text-(--color-muted) hover:text-(--color-text)" @click="manual = false">
        Use saved sign-in instead
      </button>
    </div>

    <p v-if="error || note" class="m-0 mt-3 text-xs" :class="error ? 'text-(--color-danger)' : 'text-(--color-muted)'" role="alert">{{ error || note }}</p>
  </div>
</template>
