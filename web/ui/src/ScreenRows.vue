<script setup>
import { ref } from 'vue';
import { duration } from './format.js';
import { endScreen } from './api.js';
import { visible } from './visible.js';
import ConfirmButton from './ConfirmButton.vue';

const props = defineProps({ machine: String, screens: Array, cols: Number });
const emit = defineEmits(['changed']);
const error = ref('');

async function end(id) {
  try {
    await endScreen(props.machine, id);
    error.value = '';
  } catch (e) {
    error.value = `Couldn't end it: ${e.message}`;
  }
  emit('changed');
}
</script>

<template>
  <tr v-if="!screens.length" class="border-b border-(--color-border) bg-(--color-bg-term)">
    <td :colspan="cols" class="py-2.5 pl-12 text-sm text-(--color-muted)">No screen shares.</td>
  </tr>
  <tr v-for="s in screens" :key="s.id" class="border-b border-(--color-border) bg-(--color-bg-term)" data-test="screen-row">
    <td></td>
    <td :colspan="cols - 2" class="px-3 py-2 text-sm">
      <span class="mr-2">🖥</span>
      <span>{{ s.kind === 'native' ? 'Screen Sharing app' : 'Browser viewer' }}</span>
      <span v-if="s.who" class="ml-3 text-xs" data-test="who">{{ visible(s.who) }}</span>
      <span v-if="s.from" class="ml-3 font-mono text-xs text-(--color-muted)">from {{ s.from }}</span>
      <span class="ml-3 text-xs text-(--color-muted)">for {{ duration(Date.now() / 1000 - s.since) }}</span>
    </td>
    <td class="py-2 pr-4 pl-3">
      <div class="flex justify-end">
        <ConfirmButton v-if="s.can_end !== false" label="End" confirm="Disconnect it?" :action="() => end(s.id)" />
      </div>
    </td>
  </tr>
  <tr v-if="error" class="bg-(--color-bg-term)">
    <td :colspan="cols" class="py-2 pl-12 text-sm text-(--color-danger)" role="alert">{{ error }}</td>
  </tr>
</template>
