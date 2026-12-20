<script setup>
import { inject, onBeforeUnmount, ref, watch } from 'vue';
import { revokeMachine } from './api.js';
import { manages } from './rights.js';
import ConfirmButton from './ConfirmButton.vue';

// Less common machine actions, behind ⋯. Rendered in <body> so the table's scroll box can't clip it.
const props = defineProps({ machine: { type: Object, required: true } });
const emit = defineEmits(['changed']);
// A Mac's owner and admins remove it; others get no menu. Without a provider (tests, older pages) it shows.
const isAdmin = inject('isAdmin', ref(true));
const open = ref(false);
const error = ref('');
const anchor = ref(null);
const pop = ref(null);
const style = ref({});

function place() {
  const r = anchor.value?.getBoundingClientRect();
  if (r) style.value = { position: 'fixed', top: `${r.bottom + 4}px`, right: `${Math.max(8, window.innerWidth - r.right)}px` };
}
const close = () => { open.value = false; error.value = ''; };
const onDown = e => { if (!anchor.value?.contains(e.target) && !pop.value?.contains(e.target)) close(); };
const onKey = e => { if (e.key === 'Escape') close(); };
watch(open, on => {
  if (on) place();
  const m = on ? 'addEventListener' : 'removeEventListener';
  document[m]('mousedown', onDown);
  document[m]('keydown', onKey);
  window[m]('resize', close);
  window[m]('scroll', close, true);
});
onBeforeUnmount(close);

async function remove() {
  try {
    await revokeMachine(props.machine.id);
    close();
    emit('changed');
  } catch (e) {
    error.value = e.message;
  }
}
</script>

<template>
  <span v-if="manages(machine, isAdmin)" ref="anchor" class="inline-flex">
    <button type="button" class="btn px-2" aria-label="More actions" :aria-expanded="open" data-test="machine-menu" @click="open = !open">⋯</button>
    <Teleport to="body">
      <div v-if="open" ref="pop" role="menu" :style="style"
           class="z-50 w-64 rounded-lg border border-(--color-border-strong) bg-(--color-panel-2) p-3 text-xs shadow-xl">
        <p class="m-0 mb-2 text-(--color-muted)">
          Removing {{ machine.label }} ends its tunnel now. To come back it has to join again, and whoever
          adds it then owns it. Who may use it, and everyone's saved screen sign-in for it, are forgotten.
        </p>
        <ConfirmButton label="Remove from fleet" confirm="Remove it?" :action="remove" />
        <p v-if="error" class="m-0 mt-2 text-(--color-danger)" role="alert">{{ error }}</p>
      </div>
    </Teleport>
  </span>
</template>
