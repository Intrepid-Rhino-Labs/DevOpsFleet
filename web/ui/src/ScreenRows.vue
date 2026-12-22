<script setup>
import { ref } from 'vue';
import { duration } from './format.js';
import { endScreen } from './api.js';
import { visible } from './visible.js';
import ConfirmButton from './ConfirmButton.vue';

// stacked: as a list inside a phone's machine card, instead of table rows.
const props = defineProps({ machine: String, screens: Array, cols: Number, stacked: Boolean });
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
  <ul v-if="stacked" class="m-0 list-none divide-y divide-(--color-border) rounded-lg border border-(--color-border) bg-(--color-bg-term) p-0">
    <li v-if="!screens.length" class="px-3 py-2.5 text-sm text-(--color-muted)">No screen shares.</li>
    <li v-for="s in screens" :key="s.id" class="flex items-center gap-2 py-2 pr-2 pl-3 text-sm" data-test="screen-row">
      <span class="min-w-0 flex-1">
        <span class="block">{{ s.kind === 'native' ? 'Screen Sharing app' : 'Browser viewer' }}<template v-if="s.who"> · <span data-test="who">{{ visible(s.who) }}</span></template></span>
        <span class="block text-xs text-(--color-muted)"><template v-if="s.from">from {{ s.from }} · </template>for {{ duration(Date.now() / 1000 - s.since) }}</span>
      </span>
      <ConfirmButton v-if="s.can_end !== false" label="End" confirm="Disconnect it?" :action="() => end(s.id)" />
    </li>
    <li v-if="error" class="px-3 py-2 text-sm text-(--color-danger)" role="alert">{{ error }}</li>
  </ul>
  <template v-else>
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
</template>
