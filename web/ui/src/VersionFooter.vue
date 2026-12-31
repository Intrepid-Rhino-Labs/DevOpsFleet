<script setup>
import { computed, onBeforeUnmount, onMounted, ref } from 'vue';
import { authState } from './auth.js';
import { UI_VERSION } from './uiVersion.js';
import { onlyTerminals } from './product.js';
import { visible } from './visible.js';

// Which Fleet this is: the version this page was built as, and the one the relay runs now. They're released together,
// so they differ only while a page from before an update is still open. The page soon reloads itself (versionWatch.js).
const EVERY_MS = 60000;
const server = ref('');
let timer;

async function check() {
  if (document.hidden) return;
  try {
    server.value = (await authState()).version || '';
  } catch {} // the last answer stays
}
onMounted(() => {
  check();
  timer = setInterval(check, EVERY_MS);
  document.addEventListener('visibilitychange', check);
});
onBeforeUnmount(() => {
  clearInterval(timer);
  document.removeEventListener('visibilitychange', check);
});
const stale = computed(() => server.value && UI_VERSION !== 'dev' && server.value !== UI_VERSION);
const reload = () => window.location.reload();
</script>

<template>
  <footer class="mt-auto border-t border-(--color-border) px-4 py-1.5 font-mono text-xs text-(--color-muted) sm:px-7" data-test="versions">
    {{ onlyTerminals() ? 'Fleet Terminal relay' : 'Fleet' }} · UI {{ UI_VERSION }} · Server {{ server ? visible(server) : 'not known' }}
    <button v-if="stale" type="button" class="ml-2 cursor-pointer border-0 bg-transparent p-0 font-semibold text-(--color-accent) underline"
            data-test="reload" @click="reload">New version: reload</button>
  </footer>
</template>
