<script setup>
import { computed, inject, ref } from 'vue';
import { killSession, requestUpdate } from './api.js';
import ConfirmButton from './ConfirmButton.vue';
import { manages, may } from './rights.js';
import { updateLine } from './updateLine.js';

// A machine's Fleet version, and an Update button when it's behind the relay's release.
const props = defineProps({ machine: { type: Object, required: true } });
const emit = defineEmits(['changed']);
const isAdmin = inject('isAdmin', ref(true));
const line = computed(() => updateLine(props.machine));
const busy = ref(false);
const error = ref('');

async function update() {
  busy.value = true;
  error.value = '';
  try {
    await requestUpdate(props.machine.id);
    emit('changed');
  } catch (e) {
    error.value = e.message;
  } finally {
    busy.value = false;
  }
}

// Ending every terminal session lets the agent restart into the installed update within seconds.
async function endSessions() {
  error.value = '';
  try {
    await Promise.all(props.machine.sessions.map(x => killSession(props.machine.id, x.id)));
    emit('changed');
  } catch (e) {
    error.value = e.message;
  }
}
</script>

<template>
  <div v-if="line" class="flex items-center gap-2 font-mono text-xs whitespace-nowrap" data-test="update-line">
    <span :class="{ muted: 'text-(--color-muted)', warn: 'text-(--color-warn)', danger: 'text-(--color-danger)' }[line.tone]"
          data-test="update-text">{{ line.text }}</span>
    <button v-if="line.offer && manages(machine, isAdmin)" type="button" class="btn px-2 py-0.5 text-xs" :disabled="busy" data-test="update"
            @click="update">Update to {{ line.offer }}</button>
    <ConfirmButton v-if="line.endSessions && may(machine, 'terminal')" data-test="end-sessions" label="End sessions and restart"
                   :confirm="`End ${line.endSessions} terminal session${line.endSessions === 1 ? '' : 's'}? What runs in them stops.`"
                   :action="endSessions" />
    <span v-if="error" class="text-(--color-danger)" role="alert">{{ error }}</span>
  </div>
</template>
