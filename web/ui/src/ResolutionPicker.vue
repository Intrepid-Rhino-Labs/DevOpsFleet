<script setup>
import { computed, onBeforeUnmount, onMounted, ref } from 'vue';
import { getDisplay, setDisplay } from './api.js';

// Switches the Mac's display mode for this screen share. Fewer pixels is the only way to
// make macOS Screen Sharing send less: it ignores the viewer's quality settings.
const props = defineProps({ machine: { type: String, required: true } });

const state = ref(null);
const busy = ref(false);
const error = ref('');

const pixels = id => {
  const [w, h] = id.split('@')[0].split('x').map(Number);
  return w * h;
};

const options = computed(() => {
  if (!state.value) return [];
  const base = pixels(state.value.original);
  return state.value.modes
    .filter(m => m.pixel_width * m.pixel_height <= base)
    .map(m => {
      const factor = base / (m.pixel_width * m.pixel_height);
      const note = m.id === state.value.original ? 'normal' : `${factor.toFixed(1)}× fewer pixels`;
      return { id: m.id, label: `${m.width}×${m.height}${m.retina ? ' Retina' : ''} · ${note}` };
    });
});

const valid = d => d && typeof d.original === 'string' && typeof d.current === 'string' && Array.isArray(d.modes);

async function load() {
  try {
    const d = await getDisplay(props.machine);
    if (!valid(d)) throw new Error('unexpected reply');
    state.value = d;
    error.value = '';
  } catch (e) {
    error.value = `Resolution unavailable (${e.message})`;
  }
}

async function choose(id) {
  busy.value = true;
  try {
    const d = await setDisplay(props.machine, id);
    if (!valid(d)) throw new Error('unexpected reply');
    state.value = d;
    error.value = '';
  } catch (e) {
    error.value = `Couldn't switch: ${e.message}`;
  } finally {
    busy.value = false;
  }
}

// Put the Mac back as it was. fleet-web also restores by itself after 60 s without a share.
async function restore({ keepalive = false } = {}) {
  if (!state.value?.changed) return;
  try {
    const d = await setDisplay(props.machine, 'original', { keepalive });
    if (valid(d)) state.value = d;
  } catch {}
}

const onPageHide = () => { if (state.value?.changed) restore({ keepalive: true }); };

onMounted(() => {
  load();
  window.addEventListener('pagehide', onPageHide);
});
onBeforeUnmount(() => window.removeEventListener('pagehide', onPageHide));
defineExpose({ restore, state });
</script>

<template>
  <label v-if="state" class="flex items-center gap-2 text-xs text-(--color-muted)">
    Resolution
    <select :value="state.current" :disabled="busy" data-test="resolution"
            class="rounded-md border border-(--color-border-strong) bg-(--color-bg) px-2 py-1 text-xs text-(--color-text)"
            @change="choose($event.target.value)">
      <option v-for="o in options" :key="o.id" :value="o.id">{{ o.label }}</option>
    </select>
    <span v-if="state.changed" class="text-(--color-warn)" data-test="changed-note">The Mac's own screen is at this size too</span>
  </label>
  <span v-if="error" class="text-xs text-(--color-danger)" role="alert">{{ error }}</span>
</template>
