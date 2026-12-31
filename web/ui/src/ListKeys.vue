<script setup>
import { onMounted, ref } from 'vue';
import { listListKeys, makeListKey, removeListKey } from './connected.js';
import { visible } from './visible.js';
import ConfirmButton from './ConfirmButton.vue';

// On a relay for Fleet Terminal: the keys with which a Fleet dashboard elsewhere lists this person's Macs.
const keys = ref([]);
const there = ref(false);
const name = ref('');
const made = ref(null); // { name, key }: shown once
const said = ref('');
const problem = ref('');
const busy = ref(false);
const host = window.location.host;

async function run(fn) {
  busy.value = true;
  problem.value = '';
  try {
    await fn();
  } catch (e) {
    problem.value = e.message;
  } finally {
    busy.value = false;
  }
}
async function load() {
  keys.value = await listListKeys();
  there.value = true;
}
onMounted(() => load().catch(e => { if (e.status !== 404) { there.value = true; problem.value = e.message; } }));

const make = () => run(async () => {
  made.value = await makeListKey(name.value.trim());
  name.value = said.value = '';
  await load();
});
const remove = k => () => run(async () => {
  await removeListKey(k.id);
  if (made.value?.id === k.id) made.value = null;
  await load();
});
async function copy() {
  said.value = '';
  try {
    await navigator.clipboard.writeText(made.value.key);
    said.value = 'Copied';
  } catch {
    said.value = "Couldn't copy. Select the key instead.";
  }
}
const day = s => new Date(s * 1000).toLocaleDateString([], { dateStyle: 'medium' });
</script>

<template>
  <section v-if="there" class="mb-8 rounded-xl border border-(--color-border) bg-(--color-panel) p-5" aria-labelledby="list-keys-title" data-test="list-keys">
    <h2 id="list-keys-title" class="m-0 mb-1 text-base font-semibold">Show your Macs in Fleet</h2>
    <p class="mt-0 mb-3 max-w-prose text-sm text-(--color-muted)">
      If you also have a Fleet dashboard, it can list the Macs you own here and link to them. Make a key, then paste it there under Fleet Terminal. The key can't open a terminal.
    </p>
    <ul v-if="keys.length" class="m-0 mb-3 list-none p-0">
      <li v-for="k in keys" :key="k.id" class="flex flex-wrap items-center justify-between gap-3 border-b border-(--color-border) py-2 text-sm" data-test="list-key">
        <span>{{ visible(k.name) }} <span class="ml-2 text-xs text-(--color-muted)">made {{ day(k.at) }}</span></span>
        <ConfirmButton label="Remove" confirm="Remove this key? That dashboard stops listing your Macs." :action="remove(k)" />
      </li>
    </ul>
    <div v-if="made" class="mb-4 rounded-lg border border-(--color-border-strong) p-3" data-test="made">
      <p class="mt-0 mb-2 text-sm">Copy the key for {{ visible(made.name) }} now. It isn't shown again. The address to give there is <b>{{ host }}</b>.</p>
      <div class="flex flex-wrap items-center gap-2">
        <code class="min-w-0 flex-1 basis-60 font-mono text-xs break-all select-all" data-test="key">{{ made.key }}</code>
        <button type="button" class="btn btn-primary" data-test="copy" @click="copy">Copy key</button>
        <span role="status" class="text-xs text-(--color-muted)">{{ said }}</span>
      </div>
    </div>
    <p v-if="problem" role="alert" class="mt-0 mb-3 text-sm text-(--color-danger)">{{ visible(problem) }}</p>
    <form class="flex flex-wrap items-end gap-2" data-test="list-key-form" @submit.prevent="make">
      <div class="min-w-0 flex-1 basis-60">
        <label for="list-key-name" class="mb-1 block text-sm">A name for the key</label>
        <input id="list-key-name" v-model="name" name="name" required maxlength="64" placeholder="My Fleet" autocomplete="off" class="field">
      </div>
      <button type="submit" class="btn" :disabled="busy" data-test="make">Make a key</button>
    </form>
  </section>
</template>

<style scoped>
.field {
  display: block;
  width: 100%;
  border: 1px solid var(--color-border-strong);
  border-radius: 0.5rem;
  background: var(--color-bg);
  color: var(--color-text);
  padding: 0.4rem 0.6rem;
  font-size: 1rem;
}
</style>
