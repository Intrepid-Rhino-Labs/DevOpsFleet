<script setup>
import { computed, ref } from 'vue';
import { requestUpdate } from './api.js';
import { updateLine } from './updateLine.js';
import { visible } from './visible.js';

// One button for every Mac behind the relay's release: the same request each Mac's own Update button sends.
// Shown only while some online Mac could update and isn't already.
const props = defineProps({ machines: { type: Array, required: true } });
const emit = defineEmits(['changed']);
const behind = computed(() => props.machines.filter(m => updateLine(m)?.offer));
const latest = computed(() => behind.value[0]?.latest || '');
const busy = ref(false);
const error = ref('');

async function updateAll() {
  busy.value = true;
  error.value = '';
  const asked = behind.value.map(m => ({ m, done: requestUpdate(m.id) }));
  const failed = [];
  for (const { m, done } of asked) {
    try {
      await done;
    } catch (e) {
      failed.push(`${visible(m.label || m.id)}: ${e.message}`);
    }
  }
  if (failed.length) error.value = `Not asked to update: ${failed.join('; ')}`;
  busy.value = false;
  emit('changed');
}
</script>

<template>
  <span v-if="behind.length || error" class="flex items-center gap-2" data-test="update-all">
    <span v-if="error" class="text-xs text-(--color-danger)" role="alert">{{ error }}</span>
    <button v-if="behind.length" type="button" class="btn" :disabled="busy" data-test="update-all-button"
            :title="behind.map(m => visible(m.label || m.id)).join(', ')" @click="updateAll">
      {{ busy ? 'Asking…' : `Update ${behind.length === 1 ? '1 Mac' : `all ${behind.length} Macs`} to ${visible(latest)}` }}
    </button>
  </span>
</template>
