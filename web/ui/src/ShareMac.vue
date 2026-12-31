<script setup>
import { computed, ref, useTemplateRef } from 'vue';
import { accessApi } from './api.js';
import { visible } from './visible.js';
import ConfirmButton from './ConfirmButton.vue';

// For a Mac's owner: who else may use its terminals. Nothing changes until Save, as taking it away cuts someone off.
const props = defineProps({ mac: { type: Object, required: true } });
const emit = defineEmits(['changed']);
const USE = 'fleet-terminal';
const box = useTemplateRef('box');
const people = ref(null), saved = ref(''), to = ref(''), busy = ref(false), error = ref('');

const chosen = computed(() => people.value.filter(p => p.on).map(p => p.id));
const changed = computed(() => people.value && chosen.value.join() !== saved.value);
const toName = computed(() => people.value?.find(p => p.id === to.value)?.name || '');

function show(a) {
  people.value = a.people.map(p => ({ id: p.id, name: visible(p.name), on: !!p.may?.includes(USE) }));
  saved.value = chosen.value.join();
}
async function run(fn) {
  busy.value = true;
  error.value = '';
  try {
    await fn();
  } catch (e) {
    error.value = e.message;
  } finally {
    busy.value = false;
  }
}
function open() {
  people.value = null;
  to.value = '';
  box.value.showModal();
  run(async () => show(await accessApi.get(props.mac.id)));
}
defineExpose({ open });
const save = () => run(async () => {
  await accessApi.set(props.mac.id, { everyone: [], people: Object.fromEntries(chosen.value.map(id => [id, [USE]])) });
  box.value.close();
  emit('changed');
});
const give = () => run(async () => {
  await accessApi.give(props.mac.id, to.value);
  box.value.close();
  emit('changed');
});
</script>

<template>
  <dialog ref="box" aria-labelledby="share-title" class="sheet">
    <h1 id="share-title" class="m-0 mb-2 text-lg font-semibold">Who can use {{ visible(mac.label) }}</h1>
    <p class="mt-0 mb-4 text-sm text-(--color-muted)">
      Whoever you let in sees and types in every terminal there, and can start new ones. That gives them <b class="text-(--color-text)">full control of your user account on this Mac</b>, including its files and passwords it can reach.
    </p>
    <form v-if="people" @submit.prevent="save">
      <fieldset v-if="people.length" class="m-0 border-0 p-0">
        <legend class="sr-only">People</legend>
        <label v-for="p in people" :key="p.id" class="flex min-h-9 items-center gap-2.5 text-sm" :data-person="p.id">
          <input v-model="p.on" type="checkbox" :disabled="busy"> {{ p.name }}
        </label>
      </fieldset>
      <p v-else class="m-0 text-sm text-(--color-muted)">Nobody else is here yet. An admin invites people under “People and account”.</p>
      <p class="mt-3 mb-0 text-xs text-(--color-muted)">Taking it away cuts off what that person has open. It doesn't undo what they did, or stop programs they started.</p>
      <p v-if="error" role="alert" class="mt-2 mb-0 text-sm text-(--color-danger)" data-test="error">{{ visible(error) }}</p>
      <div class="mt-4 flex justify-end gap-2">
        <button type="button" class="btn" @click="box.close()">{{ changed ? 'Cancel' : 'Close' }}</button>
        <button type="submit" class="btn btn-primary" :disabled="busy || !changed" data-test="save">Save</button>
      </div>
    </form>
    <template v-else>
      <p v-if="error" role="alert" class="m-0 text-sm text-(--color-danger)" data-test="error">{{ visible(error) }}</p>
      <div class="mt-4 flex justify-end"><button type="button" class="btn" @click="box.close()">Close</button></div>
    </template>
    <details v-if="people?.length" class="mt-4 border-t border-(--color-border) pt-3 text-sm">
      <summary class="cursor-pointer text-(--color-muted)">Give this Mac to someone else</summary>
      <div class="mt-3 flex flex-wrap items-center gap-2">
        <label for="give-to" class="sr-only">New owner</label>
        <select id="give-to" v-model="to" class="rounded-md border border-(--color-border-strong) bg-(--color-bg) px-2 py-1 text-(--color-text)" data-test="give-to">
          <option value="">Choose a person</option>
          <option v-for="p in people" :key="p.id" :value="p.id">{{ p.name }}</option>
        </select>
        <ConfirmButton v-if="to" :key="to" label="Give it away" :action="give" :confirm="`${toName} will own it, and only they can give it back. Your access ends.`" />
      </div>
    </details>
  </dialog>
</template>

<style scoped>
input[type='checkbox'] { accent-color: var(--color-accent); width: 1rem; height: 1rem; }
</style>
