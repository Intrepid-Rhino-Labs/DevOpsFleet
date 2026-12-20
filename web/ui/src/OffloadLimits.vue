<script setup>
import { computed, onMounted, ref } from 'vue';
import { limitsApi } from './api.js';
import { DAYS, NEW_HOURS } from './offloadLimits.js';

// For a Mac's owner: when it starts offload jobs. Other people's jobs and the owner's own have limits of their own.
const props = defineProps({ machine: { type: Object, required: true } });
const emit = defineEmits(['changed']);

const SETS = [{ id: 'others', label: "Other people's jobs" }, { id: 'mine', label: 'Jobs from my Macs' }];
// The limits that are a number: what it starts at when ticked, and how far it goes.
const NUMBERS = [
  { id: 'away_min', off: "Only when I'm away", label: "Only when I'm away for", unit: 'minutes', start: 15, min: 5, max: 240 },
  { id: 'cpu', off: 'Only below a share of its CPU', label: 'Only below', unit: '% CPU', start: 50, min: 10, max: 95 },
  { id: 'memory', off: 'Only below a share of its memory', label: 'Only below', unit: '% memory', start: 70, min: 10, max: 95 },
];

const form = ref(null);
const saved = ref('');
const state = ref({});
const error = ref('');
const done = ref('');
const busy = ref(false);
const body = () => ({ others: form.value.others, mine: form.value.mine });
const changed = computed(() => form.value && JSON.stringify(body()) !== saved.value);
const any = computed(() => form.value && SETS.some(s => Object.values(form.value[s.id]).some(v => (Array.isArray(v) ? v.length : v))));

function show(r) {
  form.value = { others: r.others, mine: r.mine };
  state.value = { received: r.received, understood: r.understood };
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
onMounted(() => run(async () => show(await limitsApi.get(props.machine.id))));
const save = () => run(async () => {
  show(await limitsApi.set(props.machine.id, body()));
  done.value = 'Saved.';
  emit('changed');
});
const check = () => run(async () => {
  const r = await limitsApi.get(props.machine.id);
  state.value = { received: r.received, understood: r.understood };
});

function setDay(h, day, on) {
  h.days = DAYS.map(([id]) => id).filter(id => (id === day ? on : h.days.includes(id)));
}
const label = x => props.machine.label || x;
const FIELD = 'rounded-md border border-(--color-border-strong) bg-(--color-bg) px-1.5 py-0.5 text-xs text-(--color-text)';
</script>

<template>
  <section class="border-t border-(--color-border) pt-3 lg:col-span-2" data-test="limits">
    <h4 class="m-0 mb-1 text-xs font-semibold text-(--color-muted) uppercase">Offload limits</h4>
    <p class="m-0 mb-2 max-w-prose text-xs text-(--color-muted)">
      When this Mac starts offload jobs. Every limit you turn on must be met. A job that has started runs until it ends,
      even if you come back or it goes above a percentage. With a CPU limit, jobs also run at low priority, except ones
      that use Docker. Limits don't stop someone determined to get around them, since Offload gives full control of this
      Mac's user account.
    </p>
    <form v-if="form" @submit.prevent="save">
      <div class="grid gap-4 sm:grid-cols-2">
        <fieldset v-for="s in SETS" :key="s.id" class="m-0 min-w-0 space-y-2 border-0 p-0 text-xs" :disabled="busy" :data-test="`limits-${s.id}`">
          <legend class="mb-1 p-0 font-semibold">{{ s.label }}</legend>
          <div v-for="n in NUMBERS" :key="n.id" class="flex flex-wrap items-center gap-1.5">
            <label class="flex items-center gap-1.5">
              <input type="checkbox" :checked="form[s.id][n.id] !== 0" :data-test="`${n.id}-on`"
                     @change="form[s.id][n.id] = $event.target.checked ? n.start : 0">
              {{ form[s.id][n.id] !== 0 ? n.label : n.off }}
            </label>
            <template v-if="form[s.id][n.id] !== 0">
              <input v-model.number="form[s.id][n.id]" type="number" required :min="n.min" :max="n.max" step="1"
                     class="w-16" :class="FIELD" :aria-label="`${s.label}: ${n.label} ${n.unit}`" :data-test="n.id">
              <span>{{ n.unit }}</span>
            </template>
          </div>
          <div>
            <label class="flex items-center gap-1.5">
              <input type="checkbox" :checked="form[s.id].hours.length > 0" data-test="hours-on"
                     @change="form[s.id].hours = $event.target.checked ? [NEW_HOURS()] : []">
              Only during these hours, in this Mac's time
            </label>
            <div v-for="(h, i) in form[s.id].hours" :key="i" class="mt-1.5 ml-5 space-y-1.5" data-test="window">
              <div class="flex flex-wrap items-center gap-1.5">
                <input v-model="h.from" type="time" required :class="FIELD" :aria-label="`${s.label}: from`" data-test="from">
                to
                <input v-model="h.to" type="time" required :class="FIELD" :aria-label="`${s.label}: to`" data-test="to">
                <span v-if="h.to < h.from" class="text-(--color-muted)">the next day</span>
              </div>
              <div class="flex flex-wrap gap-x-2.5 gap-y-1">
                <label v-for="[id, name] in DAYS" :key="id" class="flex items-center gap-1">
                  <input type="checkbox" :checked="h.days.includes(id)" :data-test="`day-${id}`" @change="setDay(h, id, $event.target.checked)"> {{ name }}
                </label>
              </div>
            </div>
          </div>
          <label class="flex items-center gap-1.5"><input v-model="form[s.id].on_power" type="checkbox" data-test="on_power"> Only on AC power</label>
          <label class="flex items-center gap-1.5"><input v-model="form[s.id].one_job" type="checkbox" data-test="one_job"> Only when no other offload job runs here</label>
        </fieldset>
      </div>
      <div class="mt-3 flex flex-wrap items-center gap-2 text-xs">
        <button type="submit" class="btn btn-primary" :disabled="busy || !changed" data-test="save-limits">Save limits</button>
        <span v-if="done" role="status" class="text-(--color-ok)">{{ done }}</span>
        <template v-if="any && !changed">
          <span v-if="state.received" class="text-(--color-muted)" data-test="received">{{ label('This Mac') }} has these limits.</span>
          <template v-else>
            <span class="text-(--color-warn)" data-test="received">
              {{ state.understood ? `${label('This Mac')} doesn't have these limits yet. It gets them within seconds while it's online.`
                : `${label('This Mac')} hasn't said it can use limits. It must be online, with the latest Fleet.` }}
            </span>
            <button type="button" class="btn" :disabled="busy" data-test="check-limits" @click="check">Check again</button>
          </template>
        </template>
      </div>
    </form>
    <p v-if="error" class="m-0 mt-2 text-xs text-(--color-danger)" role="alert">{{ error }}</p>
  </section>
</template>
