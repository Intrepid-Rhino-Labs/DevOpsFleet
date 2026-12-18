<script setup>
import { ago } from './format.js';
import { killSession } from './api.js';
import ConfirmButton from './ConfirmButton.vue';

const props = defineProps({ machine: String, sessions: Array, cols: Number });
const emit = defineEmits(['changed']);

async function terminate(id) {
  await killSession(props.machine, id);
  emit('changed');
}
</script>

<template>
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
