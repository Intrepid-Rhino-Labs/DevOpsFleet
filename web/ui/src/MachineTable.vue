<script setup>
import { computed, reactive } from 'vue';
import { jobLeader, leadersOf, offloadNotes } from './offloadNotes.js';
import { sentBy } from './offloadJobs.js';
import { askWhom, may, mayAny, onlyTerminals, ownerName, usable } from './rights.js';
import { computeLine, duration, pct } from './format.js';
import LoadCell from './LoadCell.vue';
import UsageBar from './UsageBar.vue';
import SessionRows from './SessionRows.vue';
import ScreenRows from './ScreenRows.vue';
import JobRows from './JobRows.vue';
import ScreenShareButton from './ScreenShareButton.vue';
import MachineMenu from './MachineMenu.vue';
import UpdateLine from './UpdateLine.vue';
import MachineDetails from './MachineDetails.vue';

const props = defineProps({ machines: { type: Array, required: true }, pairs: { type: Array, default: () => [] } });
const notes = computed(() => offloadNotes(props.pairs, props.machines));
const labels = computed(() => Object.fromEntries(props.machines.map(m => [m.id, m.label || m.id])));
// Only followers run offload jobs. Each job is for one of the follower's leaders.
const runsJobs = m => m.online && mayAny(m) && (props.pairs.some(p => !p.removed && p.follower === m.id) || !!m.offload_jobs?.length);
const sender = m => job => sentBy(jobLeader(job, leadersOf(m.id, props.pairs)), props.machines);
const emit = defineEmits(['changed']);

// Which sub-row lists are open, keyed "<machine>:sessions", ":screens" or ":jobs".
const open = reactive(new Set());
const toggle = key => (open.has(key) ? open.delete(key) : open.add(key));
const COLS = 11;
</script>

<template>
  <div class="overflow-x-auto rounded-xl border border-(--color-border) bg-(--color-panel)">
    <table class="w-full border-collapse text-left text-sm">
      <thead>
        <tr class="border-b border-(--color-border) font-mono text-[11px] tracking-wider text-(--color-muted) uppercase">
          <th class="w-6 py-2.5 pl-4"><span class="sr-only">Status</span></th>
          <th class="px-3 py-2.5 font-medium">Machine</th>
          <th class="px-2 py-2.5 font-medium">Sessions</th>
          <th class="px-2 py-2.5 font-medium">Screens</th>
          <th class="px-2 py-2.5 font-medium" title="Offload jobs this Mac runs for its leader">Jobs</th>
          <th class="px-2 py-2.5 font-medium">CPU</th>
          <th class="px-2 py-2.5 font-medium">Memory</th>
          <th class="px-2 py-2.5 font-medium">Disk</th>
          <th class="px-2 py-2.5 font-medium">Load</th>
          <th class="px-2 py-2.5 font-medium">Uptime</th>
          <th class="py-2.5 pr-4 pl-2 text-right font-medium">Actions</th>
        </tr>
      </thead>
      <tbody>
        <template v-for="m in machines" :key="m.id">
          <tr class="border-b border-(--color-border) align-middle last:border-b-0" :data-machine="m.id">
            <td class="py-3 pl-4">
              <span :class="['block size-2.5 rounded-full', m.online ? 'bg-(--color-ok) shadow-[0_0_0_4px_var(--color-glow-ok)]' : 'bg-(--color-off)']"
                    :title="m.online ? 'online' : 'offline'"></span>
            </td>
            <td class="px-3 py-3">
              <button type="button" class="cursor-pointer border-0 bg-transparent p-0 text-left font-semibold whitespace-nowrap text-inherit hover:underline"
                      data-test="toggle-details" :aria-expanded="open.has(`${m.id}:details`)" title="Details and jobs"
                      @click="toggle(`${m.id}:details`)">{{ m.label }} <span class="font-normal text-(--color-muted)">{{ open.has(`${m.id}:details`) ? '▴' : '▾' }}</span></button>
              <div class="font-mono text-xs whitespace-nowrap text-(--color-muted)">{{ [m.id, m.detail].filter(Boolean).join(' · ') }}</div>
              <div v-if="m.owner !== undefined" class="text-xs text-(--color-muted)" data-test="owner">
                {{ m.mine ? 'Yours' : m.owner ? `Owner: ${ownerName(m)}` : 'No owner' }}<template v-if="!usable(m)"> · you can't use it</template>
              </div>
              <div v-if="m.mode && m.mode !== 'native'" class="font-mono text-xs whitespace-nowrap text-(--color-accent)" data-test="compute">
                {{ computeLine(m) }}
              </div>
              <div v-if="notes[m.id]" class="max-w-64 text-xs text-pretty" data-test="offload-note"
                   :class="{ ready: 'text-(--color-accent)', busy: 'text-(--color-ok)' }[notes[m.id].state] || 'text-(--color-warn)'">{{ notes[m.id].text }}</div>
              <div v-if="m.system?.console_user" class="font-mono text-xs whitespace-nowrap text-(--color-faint)">at the Mac: {{ m.system.console_user }}</div>
              <UpdateLine :machine="m" @changed="emit('changed')" />
            </td>
            <td class="px-2 py-3">
              <button type="button" class="btn" :disabled="!m.online || m.mode === 'container' || !mayAny(m)" data-test="toggle-sessions"
                      :aria-expanded="open.has(`${m.id}:sessions`)" @click="toggle(`${m.id}:sessions`)">
                {{ m.online && m.mode !== 'container' && mayAny(m) ? m.sessions.length : '—' }}
                <span class="text-(--color-muted)">{{ open.has(`${m.id}:sessions`) ? '▴' : '▾' }}</span>
              </button>
            </td>
            <td class="px-2 py-3">
              <button type="button" class="btn" :disabled="!m.screens" data-test="toggle-screens"
                      :aria-expanded="open.has(`${m.id}:screens`)" @click="toggle(`${m.id}:screens`)">
                {{ m.screens ? m.screens.length : '—' }}
                <span class="text-(--color-muted)">{{ open.has(`${m.id}:screens`) ? '▴' : '▾' }}</span>
              </button>
            </td>
            <td class="px-2 py-3">
              <button type="button" class="btn" :disabled="!runsJobs(m)" data-test="toggle-jobs"
                      :aria-expanded="open.has(`${m.id}:jobs`)" @click="toggle(`${m.id}:jobs`)">
                {{ runsJobs(m) ? (m.offload_jobs || []).length : '—' }}
                <span class="text-(--color-muted)">{{ open.has(`${m.id}:jobs`) ? '▴' : '▾' }}</span>
              </button>
            </td>
            <td class="px-2 py-3 font-mono text-xs">{{ pct(m.system?.cpu) }}</td>
            <td class="px-2 py-3"><UsageBar :used="m.system?.mem_used" :total="m.system?.mem_total" /></td>
            <td class="px-2 py-3"><UsageBar :used="m.system?.disk_used" :total="m.system?.disk_total" /></td>
            <td class="px-2 py-3"><LoadCell :load="m.system?.load" :threads="m.system?.cpus" /></td>
            <td class="px-2 py-3 font-mono text-xs whitespace-nowrap">{{ duration(m.system?.uptime) }}</td>
            <td class="py-3 pr-4 pl-2">
              <div class="flex justify-end gap-1.5">
                <a v-if="onlyTerminals(m) && m.online && m.fterm" class="btn btn-primary whitespace-nowrap" :href="`/${m.id}/ft/`" data-test="open-fterm">Fleet Terminal</a>
                <template v-if="m.mode !== 'container' && !onlyTerminals(m)">
                  <a class="btn btn-primary" :href="may(m, 'terminal') ? `/${m.id}/` : undefined" :aria-disabled="!m.online || !may(m, 'terminal') || undefined"
                     :title="may(m, 'terminal') ? 'Open a terminal on this Mac' : `You aren't allowed a terminal here. ${askWhom(m)}.`" data-test="open-terminal">Terminal</a>
                  <a v-if="m.online && m.fterm" class="btn whitespace-nowrap" :href="`/${m.id}/ft/`" title="The terminals open in Fleet Terminal on this Mac" data-test="open-fterm">Fleet Terminal</a>
                  <ScreenShareButton :machine="m.id" :disabled="!m.online || !may(m, 'screen')"
                                     :title="may(m, 'screen') ? undefined : `You aren't allowed its screen. ${askWhom(m)}.`" />
                </template>
                <MachineMenu :machine="m" @changed="emit('changed')" />
              </div>
            </td>
          </tr>
          <MachineDetails v-if="open.has(`${m.id}:details`)" :machine="m" :pairs="pairs" :labels="labels" :sender="sender(m)" :cols="COLS"
                          @changed="emit('changed')" />
          <SessionRows v-if="m.online && open.has(`${m.id}:sessions`)" :machine="m.id" :sessions="m.sessions"
                       :cols="COLS" @changed="emit('changed')" />
          <ScreenRows v-if="m.screens && open.has(`${m.id}:screens`)" :machine="m.id" :screens="m.screens"
                      :cols="COLS" @changed="emit('changed')" />
          <JobRows v-if="runsJobs(m) && open.has(`${m.id}:jobs`)" :jobs="m.offload_jobs || []" :checked="m.checked"
                   :sender="sender(m)" :cols="COLS" />
        </template>
      </tbody>
    </table>
  </div>
</template>
