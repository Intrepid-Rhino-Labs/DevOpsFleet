<script setup>
import { ref } from 'vue';

const props = defineProps({
  label: String,
  confirm: { type: String, default: 'Sure?' },
  action: { type: Function, required: true }, // may return a promise; buttons stay disabled until it settles
});
const asking = ref(false);
const busy = ref(false);

async function yes() {
  busy.value = true;
  try {
    await props.action();
  } finally {
    busy.value = false;
    asking.value = false;
  }
}
</script>

<template>
  <span class="inline-flex items-center gap-1.5">
    <button v-if="!asking" type="button" class="btn btn-danger" @click="asking = true">{{ label }}</button>
    <template v-else>
      <span class="text-xs text-(--color-muted)">{{ confirm }}</span>
      <button type="button" class="btn btn-danger" :disabled="busy" data-test="confirm-yes" @click="yes">Yes</button>
      <button type="button" class="btn" :disabled="busy" @click="asking = false">Cancel</button>
    </template>
  </span>
</template>
