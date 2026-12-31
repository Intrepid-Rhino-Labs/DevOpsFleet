<script setup>
import { nextTick, onBeforeUnmount, onMounted, ref, useTemplateRef } from 'vue';
import { connectRelay, disconnectRelay, fetchConnected, terminalsOn } from './connected.js';
import { visible } from './visible.js';
import ConfirmButton from './ConfirmButton.vue';

// The Macs a person has on Fleet Terminal relays elsewhere. Their terminals open there: this relay only lists them.
const EVERY_MS = 20000;
const relays = ref([]);
const there = ref(false); // whether this relay can do it at all: an older one can't
const problem = ref('');
const address = ref('');
const key = ref('');
const wrong = ref('');
const busy = ref(false);
const box = useTemplateRef('box');
const first = useTemplateRef('first');
let timer;
const sentence = s => visible(s.charAt(0).toUpperCase() + s.slice(1) + (/[.!?]$/.test(s) ? '' : '.')); // the relay's errors begin small

async function look() {
  try {
    relays.value = await fetchConnected();
    there.value = true;
    problem.value = '';
  } catch (e) {
    if (e.status === 404) return clearInterval(timer);
    problem.value = 'The list may be out of date. Trying again…';
  }
}
const seen = () => { if (!document.hidden) look(); };
onMounted(() => {
  timer = setInterval(seen, EVERY_MS);
  document.addEventListener('visibilitychange', seen);
  look();
});
onBeforeUnmount(() => {
  clearInterval(timer);
  document.removeEventListener('visibilitychange', seen);
});

function open() {
  address.value = key.value = wrong.value = '';
  box.value.showModal();
}
async function connect() {
  busy.value = true;
  wrong.value = '';
  try {
    await connectRelay(address.value.trim(), key.value.trim());
    box.value.close();
    await look();
  } catch (e) {
    wrong.value = e.message;
    await nextTick();
    first.value.focus();
  } finally {
    busy.value = false;
  }
}
const disconnect = id => async () => {
  try {
    await disconnectRelay(id);
  } catch (e) {
    if (e.status !== 404) return void (problem.value = e.message);
  }
  await look();
};
</script>

<template>
  <section v-if="there" class="mt-8" aria-labelledby="terminals-title" data-test="terminal-relays">
    <div class="mb-3 flex flex-wrap items-center justify-between gap-3">
      <h2 id="terminals-title" class="m-0 text-xl font-semibold tracking-tight">Fleet Terminal</h2>
      <button type="button" class="btn" data-test="connect" @click="open">Connect a relay</button>
    </div>
    <p v-if="problem" role="alert" class="mt-0 mb-3 text-sm text-(--color-danger)">{{ visible(problem) }}</p>
    <p v-if="!relays.length" class="m-0 max-w-prose text-sm text-(--color-muted)" data-test="none">
      If you have Macs on a Fleet Terminal relay, you can list them here. Their terminals open at that relay.
    </p>
    <article v-for="r in relays" :key="r.id" class="mb-4 rounded-xl border border-(--color-border) bg-(--color-panel)" :data-relay="r.host" :aria-label="r.host">
      <div class="flex flex-wrap items-center justify-between gap-x-3 gap-y-2 px-4 py-3">
        <h3 class="m-0 min-w-0 truncate text-base font-semibold"><a :href="`https://${r.host}/`" target="_blank" rel="noopener" class="text-(--color-text) no-underline hover:underline">{{ r.host }}</a></h3>
        <ConfirmButton label="Disconnect" confirm="Stop listing these Macs here?" :action="disconnect(r.id)" />
      </div>
      <p v-if="r.problem" class="m-0 border-t border-(--color-border) px-4 py-3 text-sm text-(--color-warn)" data-test="problem">{{ sentence(r.problem) }}</p>
      <ul v-else-if="r.macs.length" class="m-0 list-none border-t border-(--color-border) px-4 py-1.5">
        <li v-for="m in r.macs" :key="m.id" class="flex min-h-10 items-center justify-between gap-3 text-sm" :data-mac="m.id">
          <span class="min-w-0 truncate">{{ visible(m.label) }}</span>
          <a v-if="m.online" :href="terminalsOn(r.host, m.id)" target="_blank" rel="noopener" class="btn" :aria-label="`Open ${visible(m.label)}`" data-test="open">Open</a>
          <span v-else class="text-xs text-(--color-muted)">Offline</span>
        </li>
      </ul>
      <p v-else class="m-0 border-t border-(--color-border) px-4 py-3 text-sm text-(--color-muted)">You have no Macs there yet.</p>
    </article>

    <dialog ref="box" aria-labelledby="connect-title" class="m-auto w-110 max-w-[92vw] rounded-xl border border-(--color-border-strong) bg-(--color-panel) p-5 text-(--color-text)">
      <form @submit.prevent="connect">
        <h2 id="connect-title" class="mt-0 mb-1 text-lg font-semibold">Connect a Fleet Terminal relay</h2>
        <p class="mt-0 mb-4 text-sm text-(--color-muted)">On that relay, open your account page and make a key under “Show your Macs in Fleet”.</p>
        <label for="relay-address" class="mb-1 block text-sm">The relay's address</label>
        <input id="relay-address" ref="first" v-model="address" name="address" required maxlength="253" placeholder="terminals.example.com" inputmode="url" autocapitalize="none" autocorrect="off" spellcheck="false" autocomplete="off" class="field mb-3" :aria-describedby="wrong ? 'connect-wrong' : undefined" :aria-invalid="!!wrong">
        <label for="relay-key" class="mb-1 block text-sm">The key</label>
        <input id="relay-key" v-model="key" name="key" required maxlength="100" autocapitalize="none" autocorrect="off" spellcheck="false" autocomplete="off" class="field font-mono" aria-describedby="key-help">
        <p id="key-help" class="mt-1 mb-4 text-xs text-(--color-muted)">It can only list your Macs. It can't open a terminal.</p>
        <p v-if="wrong" id="connect-wrong" role="alert" class="mt-0 mb-4 text-sm text-(--color-danger)" data-test="wrong">{{ sentence(wrong) }}</p>
        <div class="flex justify-end gap-2">
          <button type="button" class="btn" @click="box.close()">Cancel</button>
          <button type="submit" class="btn btn-primary" :disabled="busy" data-test="connect-yes">{{ busy ? 'Connecting…' : 'Connect' }}</button>
        </div>
      </form>
    </dialog>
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
  padding: 0.5rem 0.625rem;
  font-size: 1rem;
}
dialog::backdrop { background: rgb(0 0 0 / 0.5); }
</style>
