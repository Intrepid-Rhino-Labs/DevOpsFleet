<script setup>
import { computed, onBeforeUnmount, onMounted, provide, ref } from 'vue';
import { fetchEnrollments, fetchMachines, fetchMe } from './api.js';
import { authState } from './auth.js';
import { visible } from './visible.js';
import { addsMacs, manages } from './rights.js';
import MachineTable from './MachineTable.vue';
import MachineCards from './MachineCards.vue';
import OffloadPairs from './OffloadPairs.vue';
import ConnectedTerminals from './ConnectedTerminals.vue';
import UpdateAll from './UpdateAll.vue';
import PendingMachines from './PendingMachines.vue';
import VersionFooter from './VersionFooter.vue';

const POLL_MS = 10000;
const machines = ref(null);
const enrollments = ref([]);
const error = ref('');
const me = ref(null);
// The old Python relay has no /api/auth/state and no people page; everyone it lets in is an admin.
const oldRelay = ref(false);
// Admins manage people, and update and remove any Mac. Using one is for its owner to allow (rights.js).
const isAdmin = computed(() => me.value?.role === 'owner' || me.value?.role === 'admin');
provide('isAdmin', isAdmin);
const mayAdd = computed(() => addsMacs(me.value?.role));
const managed = computed(() => (machines.value || []).filter(m => manages(m, isAdmin.value)));
const pairs = ref([]);
// A phone gets the machines as cards: the table needs about 1,000 px.
const narrowQuery = window.matchMedia?.('(max-width: 639px)');
const narrow = ref(!!narrowQuery?.matches);
const onNarrow = e => { narrow.value = e.matches; };
let timer;
const baseTitle = document.title;
// Waiting approvals show in the tab's title too, so they're seen from other tabs.
const setWaiting = n => (document.title = n ? `(${n} waiting) ${baseTitle}` : baseTitle);

// Who is signed in: the Go relay says, with a role. The old relay has only /api/me, behind sign-in that
// admits admins only, so a name there is an admin.
async function whoAmI() {
  try {
    return (await authState()).person || null;
  } catch (e) {
    // Only a relay without the route is the old one. Any other failure leaves no one signed in here, so
    // a passing error on the Go relay can't show a member the admin buttons.
    if (e.status !== 404) return null;
    const user = await fetchMe().catch(() => '');
    if (!user) return null;
    oldRelay.value = true;
    return { id: user, name: user, role: 'admin', github_login: user };
  }
}

async function refresh() {
  try {
    const [ms, pending] = await Promise.all([fetchMachines(), fetchEnrollments().catch(() => [])]);
    machines.value = ms;
    enrollments.value = pending;
    error.value = '';
  } catch (e) {
    error.value = `Couldn't reach the fleet API (${e.message}). Retrying…`;
  }
}

function onVisible() {
  if (!document.hidden) refresh();
}

onMounted(async () => {
  refresh();
  timer = setInterval(refresh, POLL_MS);
  document.addEventListener('visibilitychange', onVisible);
  narrowQuery?.addEventListener('change', onNarrow);
  me.value = await whoAmI();
});
onBeforeUnmount(() => {
  clearInterval(timer);
  document.removeEventListener('visibilitychange', onVisible);
  narrowQuery?.removeEventListener('change', onNarrow);
});

const summary = computed(() => {
  const ms = machines.value;
  if (!ms) return 'Checking in with your machines…';
  const up = ms.filter(m => m.online).length;
  const sessions = ms.reduce((n, m) => n + m.sessions.length, 0);
  const screens = ms.reduce((n, m) => n + (m.screens?.length || 0), 0);
  const parts = [`${up} of ${ms.length} online`, `${sessions} open session${sessions === 1 ? '' : 's'}`];
  if (screens) parts.push(`${screens} screen share${screens === 1 ? '' : 's'}`);
  return parts.join(' · ');
});
</script>

<template>
  <div class="flex min-h-screen flex-col bg-(--color-bg)">
    <header class="mx-auto flex w-full max-w-[1440px] items-center justify-between px-4 py-4 sm:px-7">
      <a href="/" class="flex items-center gap-2.5 font-mono text-base font-semibold tracking-wide">
        <span class="grid size-6.5 place-items-center rounded-md bg-(--color-accent) text-xs font-extrabold text-(--color-accent-ink)">&gt;_</span>
        fleet
      </a>
      <nav class="flex items-center gap-4" aria-label="Fleet">
        <!-- The same page as Add a Mac, by the name people look for: it shows the command to run. -->
        <a v-if="mayAdd" href="/join" target="_blank" rel="noopener" class="hidden text-sm text-(--color-muted) no-underline hover:text-(--color-text) sm:inline" data-test="install">Install Fleet</a>
        <span v-if="me && oldRelay" class="flex items-center gap-2.5 text-sm text-(--color-muted)" data-test="me">
          <img v-if="me.github_login" :src="`https://github.com/${encodeURIComponent(me.github_login)}.png?size=64`" alt=""
               class="size-6.5 rounded-full border border-(--color-border-strong)">
          <span>{{ visible(me.name) }}</span>
        </span>
        <a v-else-if="me" href="/people" class="flex items-center gap-2.5 text-sm text-(--color-muted) no-underline hover:text-(--color-text)" data-test="me">
          <img v-if="me.github_login" :src="`https://github.com/${encodeURIComponent(me.github_login)}.png?size=64`" alt=""
               class="size-6.5 rounded-full border border-(--color-border-strong)">
          <span class="max-sm:sr-only">{{ visible(me.name) }}</span>
          <span class="text-xs text-(--color-faint)">{{ isAdmin ? 'People' : 'Account' }}</span>
        </a>
      </nav>
    </header>

    <main class="mx-auto w-full max-w-[1440px] px-4 pt-4 pb-16 sm:px-7">
      <p class="m-0 font-mono text-xs text-(--color-faint)"><b class="font-medium text-(--color-accent)">~</b> fleet status</p>
      <div class="mt-4 mb-1.5 flex flex-wrap items-center justify-between gap-3">
        <h1 class="m-0 text-3xl font-semibold tracking-tight">Machines</h1>
        <!-- The public join page: the command to run on the new Mac, which then waits here for approval. -->
        <span class="flex flex-wrap items-center gap-2">
          <UpdateAll v-if="managed.length" :machines="managed" @changed="refresh" />
          <a v-if="mayAdd" href="/join" target="_blank" rel="noopener" class="btn btn-primary" data-test="add-mac">Add a Mac</a>
        </span>
      </div>
      <p class="mb-6 text-(--color-muted)" data-test="summary">{{ summary }}</p>

      <p v-if="error" role="alert"
         class="mb-4 rounded-lg border border-(--color-danger)/40 px-3 py-2 text-sm text-(--color-danger)">{{ error }}</p>

      <PendingMachines v-if="enrollments.length && mayAdd" :enrollments="enrollments" :machines="machines || []" @changed="refresh" />
      <template v-if="machines">
        <MachineCards v-if="narrow" :machines="machines" :pairs="pairs" @changed="refresh" />
        <MachineTable v-else :machines="machines" :pairs="pairs" @changed="refresh" />
      </template>
      <div class="mt-8">
        <OffloadPairs :machines="machines || []" @waiting="setWaiting" @pairs="p => (pairs = p)" />
      </div>
      <ConnectedTerminals v-if="me && !oldRelay" />

      <p class="mt-6 text-xs text-(--color-faint)">
        Sessions keep running after you close the page. Screen sharing shows whoever is logged in at the Mac.
      </p>
    </main>
    <VersionFooter />
  </div>
</template>
