<script setup>
import { onBeforeUnmount, ref, watch } from 'vue';
import { navigate } from './nav.js';

// Opens Apple's Screen Sharing through the fleet:// helper (fleet/install-link-handler) on desktop
// Macs, or the browser viewer. A custom scheme gives no signal when nothing handles it, so the
// helper counts as missing when the page keeps focus for NATIVE_WAIT_MS after the launch.
const NATIVE_WAIT_MS = 1500;
const PREF_KEY = 'fleet.screenShare';

const props = defineProps({ machine: { type: String, required: true }, disabled: Boolean });

const menuOpen = ref(false);
const fallback = ref(false);
// The menu and the fallback prompt render in <body>, outside the table's scroll box (which
// would clip them), at fixed coordinates under the button.
const anchor = ref(null);
const pop = ref(null);
const popStyle = ref({});

function place() {
  const r = anchor.value?.getBoundingClientRect();
  if (!r) return;
  popStyle.value = { position: 'fixed', top: `${r.bottom + 4}px`, right: `${Math.max(8, window.innerWidth - r.right)}px` };
}

function closeAll() {
  menuOpen.value = false;
  fallback.value = false;
}

function onDocDown(e) {
  if (!anchor.value?.contains(e.target) && !pop.value?.contains(e.target)) closeAll();
}

function onKey(e) {
  if (e.key === 'Escape') closeAll();
}

watch([menuOpen, fallback], ([m, f]) => {
  const on = m || f;
  if (on) place();
  const method = on ? 'addEventListener' : 'removeEventListener';
  document[method]('mousedown', onDocDown);
  document[method]('keydown', onKey);
  window[method]('resize', closeAll);
  window[method]('scroll', closeAll, true);
});
let waitTimer;
let cleanup = () => {};

function isMacDesktop() {
  return /Macintosh/.test(navigator.userAgent) && !(navigator.maxTouchPoints > 1);
}

function readPref() {
  try {
    const v = localStorage.getItem(PREF_KEY);
    if (v === 'native' || v === 'web') return v;
  } catch {}
  return isMacDesktop() ? 'native' : 'web';
}

function savePref(v) {
  try { localStorage.setItem(PREF_KEY, v); } catch {}
}

const pref = ref(readPref());

function openWeb() {
  fallback.value = false;
  // Same tab: disconnecting from the viewer comes back to the dashboard.
  navigate(`/${props.machine}/screen`);
}

function openNative() {
  fallback.value = false;
  cleanup();
  const left = () => { clearTimeout(waitTimer); cleanup(); };
  const onVis = () => { if (document.hidden) left(); };
  window.addEventListener('blur', left);
  document.addEventListener('visibilitychange', onVis);
  cleanup = () => {
    window.removeEventListener('blur', left);
    document.removeEventListener('visibilitychange', onVis);
    cleanup = () => {};
  };
  waitTimer = setTimeout(() => { cleanup(); fallback.value = true; }, NATIVE_WAIT_MS);
  navigate(`fleet://screen/${props.machine}`);
}

function launch(kind = pref.value) {
  menuOpen.value = false;
  if (kind !== pref.value) {
    pref.value = kind;
    savePref(kind);
  }
  kind === 'native' ? openNative() : openWeb();
}

onBeforeUnmount(() => { clearTimeout(waitTimer); cleanup(); closeAll(); });
defineExpose({ launch, fallback });
</script>

<template>
  <span ref="anchor" class="inline-flex">
    <button type="button" class="btn rounded-r-none" :disabled="disabled" title="Share this Mac's screen" data-test="screen-share" @click="launch()">
      Screen
    </button>
    <button type="button" class="btn rounded-l-none border-l-0 px-1.5" :disabled="disabled" aria-label="Screen share options"
            :aria-expanded="menuOpen" data-test="screen-menu" @click="menuOpen = !menuOpen">▾</button>
    <Teleport to="body">
    <div v-if="menuOpen" ref="pop" role="menu" :style="popStyle"
         class="z-50 w-56 rounded-lg border border-(--color-border-strong) bg-(--color-panel-2) p-1 shadow-xl">
      <button type="button" role="menuitem" data-test="pick-native"
              class="block w-full cursor-pointer rounded-md px-2.5 py-1.5 text-left text-xs hover:bg-(--color-border)" @click="launch('native')">
        Screen Sharing app <span v-if="pref === 'native'" class="text-(--color-muted)">· default</span>
        <span class="block text-(--color-muted)">Needs the fleet helper on this Mac</span>
      </button>
      <button type="button" role="menuitem" data-test="pick-web"
              class="block w-full cursor-pointer rounded-md px-2.5 py-1.5 text-left text-xs hover:bg-(--color-border)" @click="launch('web')">
        In the browser <span v-if="pref === 'web'" class="text-(--color-muted)">· default</span>
        <span class="block text-(--color-muted)">Works anywhere</span>
      </button>
    </div>
    <div v-if="fallback" ref="pop" role="alert" data-test="native-fallback" :style="popStyle"
         class="z-50 w-72 rounded-lg border border-(--color-border-strong) bg-(--color-panel-2) p-3 text-xs shadow-xl">
      <p class="m-0 mb-2">Screen Sharing didn't open. The fleet helper may not be installed on this Mac.</p>
      <p class="m-0 mb-2 text-(--color-muted)">To install it, run <code class="font-mono text-(--color-text)">fleet/install-link-handler</code> from the fleet repo.</p>
      <div class="flex gap-1.5">
        <button type="button" class="btn btn-primary" data-test="fallback-web" @click="launch('web')">Open in browser</button>
        <button type="button" class="btn" @click="fallback = false">Dismiss</button>
      </div>
    </div>
    </Teleport>
  </span>
</template>
