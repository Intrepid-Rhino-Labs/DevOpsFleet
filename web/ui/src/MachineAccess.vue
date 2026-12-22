<script setup>
import { computed, onMounted, reactive, ref } from 'vue';
import { accessApi } from './api.js';
import { USES } from './rights.js';
import { visible } from './visible.js';
import ConfirmButton from './ConfirmButton.vue';

// For a Mac's owner: who else may use it, and giving it to someone else. Nothing changes until Save, as taking a
// permission away ends what that person has open.
const props = defineProps({ machine: { type: Object, required: true } });
const emit = defineEmits(['changed']);

const rows = ref(null); // everyone first, then each person: { id, name, uses, own }
const saved = ref('');
const error = ref('');
const done = ref('');
const busy = ref(false);
const to = ref('');

const everyone = computed(() => rows.value[0]);
const people = computed(() => rows.value.slice(1));
// What a row allows now: someone with no setting of their own has everyone's.
const usesOf = row => (row.own ? row.uses : everyone.value.uses);
const body = () => ({ everyone: everyone.value.uses, people: Object.fromEntries(people.value.filter(p => p.own).map(p => [p.id, p.uses])) });
const changed = computed(() => rows.value && JSON.stringify(body()) !== saved.value);

function show(a) {
  rows.value = [{ id: '', name: 'Everyone', uses: a.everyone, own: true },
    ...a.people.map(p => ({ id: p.id, name: visible(p.name), uses: p.may || [], own: p.may !== null }))].map(r => reactive(r));
  saved.value = JSON.stringify(body());
}

async function run(fn) {
  busy.value = true;
  error.value = done.value = '';
  try {
    await fn();
  } catch (e) {
    error.value = e.message;
  } finally {
    busy.value = false;
  }
}
onMounted(() => run(async () => show(await accessApi.get(props.machine.id))));

function set(row, use, on) {
  const now = usesOf(row);
  row.uses = USES.map(u => u.id).filter(id => (id === use ? on : now.includes(id)));
  row.own = true;
}
const save = () => run(async () => {
  show(await accessApi.set(props.machine.id, body()));
  done.value = 'Saved.';
  emit('changed');
});
const give = () => run(async () => {
  await accessApi.give(props.machine.id, to.value);
  emit('changed');
});
const toName = computed(() => people.value.find(p => p.id === to.value)?.name || '');
</script>

<template>
  <section class="border-t border-(--color-border) pt-3 lg:col-span-2" data-test="access">
    <h4 :id="`access-${machine.id}`" class="m-0 mb-1 text-xs font-semibold text-(--color-muted) uppercase">Who can use this Mac</h4>
    <p class="m-0 mb-2 max-w-prose text-xs text-(--color-muted)">
      It's yours, so only you decide, for admins too. Terminal and Offload each give full control of this Mac's user
      account, so blocking only Screen doesn't keep someone out. Offload lets the Macs that person owns send jobs here.
    </p>
    <template v-if="rows">
      <form @submit.prevent="save">
        <!-- Scrolls sideways by itself on a phone, instead of widening the page. -->
        <div class="max-w-full overflow-x-auto" tabindex="0" role="region" :aria-labelledby="`access-${machine.id}`">
        <table class="border-collapse text-left text-xs" :aria-labelledby="`access-${machine.id}`">
          <thead>
            <tr class="text-(--color-faint)">
              <th scope="col" class="py-1 pr-4 font-medium">Who</th>
              <th v-for="u in USES" :key="u.id" scope="col" class="px-3 py-1 text-center font-medium">{{ u.label }}</th>
              <th scope="col"><span class="sr-only">Own setting</span></th>
            </tr>
          </thead>
          <tbody>
            <tr v-for="r in rows" :key="r.id" class="border-t border-(--color-border)" data-test="access-row">
              <th scope="row" class="max-w-40 py-1.5 pr-4 font-normal break-words" :class="{ 'font-semibold': !r.id }">{{ r.name }}</th>
              <td v-for="u in USES" :key="u.id" class="px-3 py-1.5 text-center">
                <input type="checkbox" :checked="usesOf(r).includes(u.id)" :disabled="busy" :aria-label="`${r.name}: ${u.label}`"
                       :data-test="`use-${u.id}`" @change="set(r, u.id, $event.target.checked)">
              </td>
              <td class="py-1.5 pl-3 text-(--color-faint)">
                <span v-if="!r.own">as everyone</span>
                <button v-else-if="r.id" type="button" class="btn px-2 py-0.5 text-xs" :disabled="busy" data-test="as-everyone" @click="r.own = false">Same as everyone</button>
              </td>
            </tr>
          </tbody>
        </table>
        </div>
        <p v-if="!people.length" class="m-0 mt-1 text-xs text-(--color-faint)">Nobody else is in this fleet yet.</p>
        <div class="mt-2 flex flex-wrap items-center gap-2">
          <button type="submit" class="btn btn-primary" :disabled="busy || !changed" data-test="save-access">Save</button>
          <span class="text-xs text-(--color-muted)">Taking a permission away ends what that person has open.</span>
          <span v-if="done" role="status" class="text-xs text-(--color-ok)">{{ done }}</span>
        </div>
      </form>
      <form v-if="people.length" class="mt-4 flex flex-wrap items-center gap-2 text-xs" data-test="give" @submit.prevent>
        <label :for="`give-${machine.id}`">Give this Mac to someone else</label>
        <select :id="`give-${machine.id}`" v-model="to" data-test="give-to"
                class="rounded-md border border-(--color-border-strong) bg-(--color-bg) px-2 py-1 text-(--color-text)">
          <option value="">Choose a person</option>
          <option v-for="p in people" :key="p.id" :value="p.id">{{ p.name }}</option>
        </select>
        <ConfirmButton v-if="to" :key="to" label="Give it away" :action="give"
                       :confirm="`${toName} will own it, and only they can give it back. Everyone's access ends, yours too.`" />
      </form>
    </template>
    <p v-if="error" class="m-0 mt-2 text-xs text-(--color-danger)" role="alert">{{ error }}</p>
  </section>
</template>
