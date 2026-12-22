<script setup>
import { ago } from './format.js';
import { killSession } from './api.js';
import ConfirmButton from './ConfirmButton.vue';

// stacked: as a list inside a phone's machine card, instead of table rows.
const props = defineProps({ machine: String, sessions: Array, cols: Number, stacked: Boolean });
const emit = defineEmits(['changed']);

async function terminate(id) {
  await killSession(props.machine, id);
  emit('changed');
}
</script>

<template>
  <ul v-if="stacked" class="m-0 list-none divide-y divide-(--color-border) rounded-lg border border-(--color-border) bg-(--color-bg-term) p-0">
    <li v-if="!sessions.length" class="px-3 py-2.5 text-sm text-(--color-muted)">No open sessions.</li>
    <li v-for="s in sessions" :key="s.id" class="flex items-center gap-2 py-1 pr-2 pl-3" data-test="session-row">
      <a class="min-w-0 flex-1 py-2 no-underline" :href="`/${machine}/#s=${encodeURIComponent(s.id)}`">
        <span class="block truncate font-mono text-sm"><span class="mr-2 text-(--color-accent)">❯</span>{{ s.title || 'shell' }}</span>
        <span class="block text-xs text-(--color-muted)">started {{ ago(s.started) }}<template v-if="s.viewers"> · {{ s.viewers }} viewing</template></span>
      </a>
      <ConfirmButton label="End" confirm="End it?" :action="() => terminate(s.id)" />
    </li>
  </ul>
  <template v-else>
  <tr v-if="!sessions.length" class="border-b border-(--color-border) bg-(--color-bg-term)">
    <td :colspan="cols" class="py-2.5 pl-12 text-sm text-(--color-muted)">No open sessions.</td>
  </tr>
  <tr v-for="s in sessions" :key="s.id" class="border-b border-(--color-border) bg-(--color-bg-term)" data-test="session-row">
    <td></td>
    <td :colspan="cols - 2" class="px-3 py-2">
      <span class="mr-2 font-mono text-(--color-accent)">❯</span>
      <span class="font-mono text-sm">{{ s.title || 'shell' }}</span>
      <span class="ml-3 text-xs text-(--color-muted)">started {{ ago(s.started) }}</span>
      <span v-if="s.viewers" class="ml-3 text-xs text-(--color-muted)">· {{ s.viewers }} viewing</span>
    </td>
    <td class="py-2 pr-4 pl-3">
      <div class="flex justify-end gap-1.5">
        <a class="btn" :href="`/${machine}/#s=${encodeURIComponent(s.id)}`">Open</a>
        <ConfirmButton label="Terminate" confirm="End it?" :action="() => terminate(s.id)" />
      </div>
    </td>
  </tr>
</template>
</template>
