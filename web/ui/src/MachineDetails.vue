<script setup>
import { computed, inject, onMounted, ref, watch } from 'vue';
import { bytes, duration } from './format.js';
import { autoUpdateFleet, fetchJobs } from './api.js';
import { historyLine, jobLine, NO_PAIR, offloadRole } from './offloadJobs.js';
import { askWhom, manages, mayAny, onlyTerminals, usable } from './rights.js';
import MachineAccess from './MachineAccess.vue';
import OffloadLimits from './OffloadLimits.vue';
import { updateLine } from './updateLine.js';
import { visible } from './visible.js';

// One Mac in full, under its row: what it is, its place in offload, and the jobs it runs and ran. The jobs are
// read from the Mac when this opens, and again each time the dashboard refreshes the Mac.
const props = defineProps({
  machine: { type: Object, required: true }, pairs: { type: Array, default: () => [] },
  labels: { type: Object, default: () => ({}) },
  sender: { type: Function, default: () => '' }, // who sent a job, as text
  cols: { type: Number, default: 2 },
  stacked: Boolean, // inside a phone's machine card, instead of a table row
});

const emit = defineEmits(['changed']);
// Its owner and admins change a Mac. Without a provider (tests, older pages) it shows.
const isAdmin = inject('isAdmin', ref(true));
const saving = ref(false);
const autoError = ref('');
async function setAuto(on) {
  saving.value = true;
  autoError.value = '';
  try {
    await autoUpdateFleet(props.machine.id, on);
    emit('changed');
  } catch (e) {
    autoError.value = e.message;
  } finally {
    saving.value = false;
  }
}

const jobs = ref(null);
const error = ref('');
async function load() {
  if (!mayAny(props.machine)) return;
  try {
    jobs.value = await fetchJobs(props.machine.id);
    error.value = '';
  } catch (e) {
    error.value = e.message;
  }
}
onMounted(load);
watch(() => props.machine.checked, load);

const s = computed(() => props.machine.system || {});
const label = id => visible(props.labels[id] || id);
const facts = computed(() => [
  ['Hostname', s.value.hostname], ['macOS', s.value.os], ['Chip', { arm64: 'Apple silicon', x86_64: 'Intel' }[s.value.arch] || s.value.arch],
  ['CPUs', s.value.cpus], ['Memory', s.value.mem_total ? bytes(s.value.mem_total) : ''],
  ['Disk', s.value.disk_total ? `${bytes(s.value.disk_used)} used of ${bytes(s.value.disk_total)}` : ''],
  ['Up for', s.value.uptime != null ? duration(s.value.uptime) : ''], ['At the Mac', s.value.console_user],
  ['Fleet', updateLine(props.machine)?.text],
].filter(([, v]) => v !== '' && v != null).map(([k, v]) => [k, visible(String(v))]));
// Someone else's Mac may be in pairs the relay doesn't tell of, so nothing is said where none is known.
const role = computed(() => {
  const r = offloadRole(props.machine.id, props.pairs, label);
  return props.machine.mine === false && r === NO_PAIR ? '' : r;
});
const running = computed(() => (jobs.value?.running || props.machine.offload_jobs || []).map(j => ({ id: j.id, sender: props.sender(j), ...jobLine(j, props.machine.checked) })));
const recent = computed(() => (jobs.value?.recent || []).map(j => ({ id: j.id, sender: props.sender(j), ...historyLine(j, props.machine.checked) })));
// Ten a page. A refresh keeps the page, unless it no longer has any jobs.
const PAGE = 10;
const page = ref(0);
const pages = computed(() => Math.max(1, Math.ceil(recent.value.length / PAGE)));
watch(pages, n => { if (page.value >= n) page.value = n - 1; });
const shown = computed(() => recent.value.slice(page.value * PAGE, (page.value + 1) * PAGE));
const TONE = { ok: 'text-(--color-ok)', danger: 'text-(--color-danger)', muted: 'text-(--color-muted)' };
</script>

<template>
  <component :is="stacked ? 'div' : 'tr'" :class="stacked ? 'rounded-lg border border-(--color-border) bg-(--color-bg-term)' : 'border-b border-(--color-border) bg-(--color-bg-term)'"
             data-test="machine-details">
    <td v-if="!stacked"></td>
    <component :is="stacked ? 'div' : 'td'" :colspan="stacked ? undefined : cols - 1" class="px-3 py-3 pr-4">
      <div class="grid grid-cols-[minmax(0,1fr)] gap-4 lg:grid-cols-[minmax(0,18rem)_minmax(0,1fr)]">
        <section>
          <h4 class="m-0 mb-1.5 text-xs font-semibold text-(--color-muted) uppercase">This Mac</h4>
          <dl class="m-0 grid grid-cols-[max-content_1fr] gap-x-3 gap-y-1 text-xs" data-test="facts">
            <template v-for="[k, v] in facts" :key="k">
              <dt class="text-(--color-faint)">{{ k }}</dt>
              <dd class="m-0 min-w-0 break-words">{{ v }}</dd>
            </template>
          </dl>
          <p v-if="role" class="m-0 mt-2 text-xs" data-test="role">{{ role }}</p>
          <template v-if="manages(machine, isAdmin) && machine.version">
            <label class="mt-3 flex items-center gap-1.5 text-xs">
              <input type="checkbox" :checked="machine.auto_update === true" :disabled="saving" data-test="auto-update-fleet"
                     @change="setAuto($event.target.checked)">
              Install new Fleet releases automatically
            </label>
            <p class="m-0 mt-1 text-xs text-(--color-muted)">
              With it on, the relay asks this Mac for each new release, as the Update button does, once no offload job
              runs here. The Mac still installs only a newer build that is signed and notarized as its own.
            </p>
            <p v-if="autoError" class="m-0 mt-1 text-xs text-(--color-danger)" role="alert">{{ autoError }}</p>
          </template>
        </section>

        <p v-if="onlyTerminals(machine) && usable(machine)" class="m-0 text-xs text-(--color-muted)" data-test="only-terminals">
          This Mac shares only the terminals open in Fleet Terminal, and only with you. Fleet Terminal updates itself, and turns this off on the Mac.
        </p>
        <p v-else-if="!mayAny(machine)" class="m-0 text-xs text-(--color-muted)" data-test="not-allowed">
          You aren't allowed to use this Mac, so you see only how busy it is, not its sessions, screens or jobs. {{ askWhom(machine) }}.
        </p>
        <section v-else class="min-w-0">
          <h4 class="m-0 mb-1.5 text-xs font-semibold text-(--color-muted) uppercase">Offload jobs running</h4>
          <p v-if="!running.length" class="m-0 text-xs text-(--color-muted)">None.</p>
          <ul v-else class="m-0 list-none space-y-1 p-0 text-xs" data-test="running">
            <li v-for="j in running" :key="j.id" class="flex flex-wrap items-baseline gap-x-2">
              <span :class="j.agent ? '' : 'font-mono'" class="break-all">{{ j.what }}</span>
              <span v-if="j.repo" class="text-(--color-muted)">{{ j.repo }}</span>
              <span v-if="j.sender" class="text-(--color-muted)" data-test="sent-by">{{ j.sender }}</span>
              <span v-if="j.time" class="text-(--color-faint)">{{ j.time }}</span>
              <span class="font-mono text-(--color-faint)">{{ j.id }}</span>
            </li>
          </ul>

          <h4 class="m-0 mt-3 mb-1.5 text-xs font-semibold text-(--color-muted) uppercase">Recent jobs (7 days)</h4>
          <p v-if="error" class="m-0 text-xs text-(--color-danger)" role="alert">{{ error }}</p>
          <p v-else-if="!jobs" class="m-0 text-xs text-(--color-muted)">Loading…</p>
          <p v-else-if="!jobs.available" class="m-0 text-xs text-(--color-muted)" data-test="unavailable">
            {{ machine.online ? "This Mac's Fleet is too old to report its jobs. Update it to see them." : "It's offline, so its jobs can't be read." }}
          </p>
          <p v-else-if="!recent.length" class="m-0 text-xs text-(--color-muted)">None in the last 7 days.</p>
          <ul v-else class="m-0 list-none space-y-1.5 p-0 text-xs" data-test="recent">
            <li v-for="j in shown" :key="j.id" data-test="recent-job">
              <div class="flex flex-wrap items-baseline gap-x-2">
                <span class="font-semibold" :class="TONE[j.tone]">{{ j.state }}</span>
                <span :class="j.agent ? '' : 'font-mono'" class="break-all">{{ j.what }}</span>
                <span v-if="j.repo" class="text-(--color-muted)">{{ j.repo }}</span>
                <span v-if="j.sender" class="text-(--color-muted)" data-test="sent-by">{{ j.sender }}</span>
                <span v-if="j.when" class="text-(--color-faint)">{{ j.when }}</span>
                <span v-if="j.ran" class="text-(--color-faint)">ran {{ j.ran }}</span>
                <span class="font-mono text-(--color-faint)">{{ j.id }}</span>
              </div>
              <div v-if="j.note" class="truncate text-(--color-muted)" :title="j.note">{{ j.note }}</div>
            </li>
          </ul>
          <nav v-if="pages > 1" class="mt-2 flex items-center gap-2 text-xs" aria-label="Recent jobs pages" data-test="pages">
            <button type="button" class="btn" :disabled="page === 0" data-test="newer" @click="page--">Newer</button>
            <span class="text-(--color-muted)" data-test="page">{{ page * PAGE + 1 }}–{{ Math.min((page + 1) * PAGE, recent.length) }} of {{ recent.length }}</span>
            <button type="button" class="btn" :disabled="page >= pages - 1" data-test="older" @click="page++">Older</button>
          </nav>
        </section>
        <MachineAccess v-if="machine.mine && !onlyTerminals(machine)" :machine="machine" @changed="emit('changed')" />
        <OffloadLimits v-if="machine.mine && machine.mode !== 'container' && !onlyTerminals(machine)" :machine="machine" @changed="emit('changed')" />
      </div>
    </component>
  </component>
</template>
