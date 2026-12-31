<script setup>
import { computed, reactive } from 'vue';
import { jobLeader, leadersOf, offloadNotes } from './offloadNotes.js';
import { sentBy } from './offloadJobs.js';
import { askWhom, may, mayAny, onlyTerminals, ownerName, usable } from './rights.js';
import { computeLine, duration, loadRatios, pct, percent } from './format.js';
import SessionRows from './SessionRows.vue';
import ScreenRows from './ScreenRows.vue';
import JobRows from './JobRows.vue';
import ScreenShareButton from './ScreenShareButton.vue';
import MachineMenu from './MachineMenu.vue';
import UpdateLine from './UpdateLine.vue';
import MachineDetails from './MachineDetails.vue';

// The machine list on a phone: one card per Mac, with what the table shows in columns as lines, and the
// actions as big buttons. The same rows open under it as in the table, as lists.
const props = defineProps({ machines: { type: Array, required: true }, pairs: { type: Array, default: () => [] } });
const emit = defineEmits(['changed']);
const notes = computed(() => offloadNotes(props.pairs, props.machines));
const labels = computed(() => Object.fromEntries(props.machines.map(m => [m.id, m.label || m.id])));
const runsJobs = m => m.online && mayAny(m) && (props.pairs.some(p => !p.removed && p.follower === m.id) || !!m.offload_jobs?.length);
const sender = m => job => sentBy(jobLeader(job, leadersOf(m.id, props.pairs)), props.machines);
const usesTerminal = m => m.online && m.mode !== 'container' && mayAny(m);

const open = reactive(new Set());
const toggle = key => (open.has(key) ? open.delete(key) : open.add(key));

// "CPU 12% · Memory 50% · Load 0.10 · up 1d 1h": the table's columns in one line.
function stats(m) {
  const s = m.system;
  if (!s) return '';
  const load = loadRatios(s.load, s.cpus);
  return [
    `CPU ${pct(s.cpu)}`,
    `Memory ${pct(percent(s.mem_used, s.mem_total))}`,
    `Disk ${pct(percent(s.disk_used, s.disk_total))}`,
    load ? `Load ${load[0].toFixed(2)}` : '',
    s.uptime ? `up ${duration(s.uptime)}` : '',
  ].filter(Boolean).join(' · ');
}
</script>

<template>
  <ul class="m-0 flex list-none flex-col gap-3 p-0" aria-label="Machines">
    <li v-for="m in machines" :key="m.id" :data-machine="m.id"
        class="rounded-xl border border-(--color-border) bg-(--color-panel) p-4">
      <div class="flex items-start gap-3">
        <span :class="['mt-1.5 block size-2.5 flex-none rounded-full', m.online ? 'bg-(--color-ok) shadow-[0_0_0_4px_var(--color-glow-ok)]' : 'bg-(--color-off)']"
              :title="m.online ? 'online' : 'offline'"><span class="sr-only">{{ m.online ? 'online' : 'offline' }}</span></span>
        <div class="min-w-0 flex-1">
          <h2 class="m-0 text-base font-semibold text-balance">{{ m.label }}</h2>
          <div class="font-mono text-xs break-all text-(--color-muted)">{{ [m.id, m.detail].filter(Boolean).join(' · ') }}</div>
        </div>
        <MachineMenu :machine="m" @changed="emit('changed')" />
      </div>

      <div class="mt-2 flex flex-col gap-0.5 text-xs">
        <div v-if="m.owner !== undefined" class="text-(--color-muted)" data-test="owner">
          {{ m.mine ? 'Yours' : m.owner ? `Owner: ${ownerName(m)}` : 'No owner' }}<template v-if="!usable(m)"> · you can't use it</template>
        </div>
        <div v-if="stats(m)" class="font-mono text-(--color-muted)" data-test="stats">{{ stats(m) }}</div>
        <div v-if="m.mode && m.mode !== 'native'" class="font-mono text-(--color-accent)" data-test="compute">{{ computeLine(m) }}</div>
        <div v-if="notes[m.id]" class="text-pretty" data-test="offload-note"
             :class="{ ready: 'text-(--color-accent)', busy: 'text-(--color-ok)' }[notes[m.id].state] || 'text-(--color-warn)'">{{ notes[m.id].text }}</div>
        <div v-if="m.system?.console_user" class="font-mono text-(--color-faint)">at the Mac: {{ m.system.console_user }}</div>
        <UpdateLine :machine="m" @changed="emit('changed')" />
      </div>

      <a v-if="onlyTerminals(m) && m.online && m.fterm" class="btn btn-primary mt-3 flex min-h-11 justify-center" :href="`/${m.id}/ft/`" data-test="open-fterm">Fleet Terminal</a>
      <div v-if="m.mode !== 'container' && !onlyTerminals(m)" class="mt-3 grid grid-cols-2 gap-2">
        <a class="btn btn-primary min-h-11 justify-center" :href="may(m, 'terminal') ? `/${m.id}/` : undefined"
           :aria-disabled="!m.online || !may(m, 'terminal') || undefined"
           :title="may(m, 'terminal') ? 'Open a terminal on this Mac' : `You aren't allowed a terminal here. ${askWhom(m)}.`" data-test="open-terminal">Terminal</a>
        <a v-if="m.online && m.fterm" class="btn min-h-11 justify-center" :href="`/${m.id}/ft/`" title="The terminals open in Fleet Terminal on this Mac" data-test="open-fterm">Fleet Terminal</a>
        <ScreenShareButton class="w-full [&>button]:min-h-11 [&>button:first-child]:flex-1 [&>button:first-child]:justify-center" :machine="m.id" :disabled="!m.online || !may(m, 'screen')"
                           :title="may(m, 'screen') ? undefined : `You aren't allowed its screen. ${askWhom(m)}.`" />
      </div>

      <section v-if="usesTerminal(m) && m.sessions.length" class="mt-3" :aria-label="`Sessions on ${m.label}`">
        <SessionRows stacked :machine="m.id" :sessions="m.sessions" @changed="emit('changed')" />
      </section>

      <div class="mt-3 flex flex-wrap gap-2 text-sm">
        <button v-if="m.screens?.length" type="button" class="btn min-h-11" data-test="toggle-screens"
                :aria-expanded="open.has(`${m.id}:screens`)" @click="toggle(`${m.id}:screens`)">
          Screen shares {{ m.screens.length }} <span class="text-(--color-muted)" aria-hidden="true">{{ open.has(`${m.id}:screens`) ? '▴' : '▾' }}</span>
        </button>
        <button v-if="runsJobs(m)" type="button" class="btn min-h-11" data-test="toggle-jobs"
                :aria-expanded="open.has(`${m.id}:jobs`)" @click="toggle(`${m.id}:jobs`)">
          Jobs {{ (m.offload_jobs || []).length }} <span class="text-(--color-muted)" aria-hidden="true">{{ open.has(`${m.id}:jobs`) ? '▴' : '▾' }}</span>
        </button>
        <button type="button" class="btn min-h-11" data-test="toggle-details"
                :aria-expanded="open.has(`${m.id}:details`)" @click="toggle(`${m.id}:details`)">
          Details <span class="text-(--color-muted)" aria-hidden="true">{{ open.has(`${m.id}:details`) ? '▴' : '▾' }}</span>
        </button>
      </div>

      <div v-if="m.screens && open.has(`${m.id}:screens`)" class="mt-2">
        <ScreenRows stacked :machine="m.id" :screens="m.screens" @changed="emit('changed')" />
      </div>
      <div v-if="runsJobs(m) && open.has(`${m.id}:jobs`)" class="mt-2">
        <JobRows stacked :jobs="m.offload_jobs || []" :checked="m.checked" :sender="sender(m)" />
      </div>
      <MachineDetails v-if="open.has(`${m.id}:details`)" stacked class="mt-2" :machine="m" :pairs="pairs" :labels="labels"
                      :sender="sender(m)" @changed="emit('changed')" />
    </li>
  </ul>
</template>
