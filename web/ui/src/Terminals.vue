<script setup>
import { computed, nextTick, onBeforeUnmount, onMounted, reactive, ref, useTemplateRef } from 'vue';
import { fetchMachines, revokeMachine } from './api.js';
import { authState } from './auth.js';
import { navigate } from './nav.js';
import { addsMacs } from './rights.js';
import { fetchSessions, newSessionAt, sessionAt, stateName, terminalsAt } from './sessions.js';
import { visible } from './visible.js';
import AddMac from './AddMac.vue';
import BrandMark from './BrandMark.vue';
import ConfirmButton from './ConfirmButton.vue';
import ShareMac from './ShareMac.vue';
import VersionFooter from './VersionFooter.vue';

// The home of a relay for Fleet Terminal only: the Macs that are yours or shared with you, and what is open on each.
const EVERY_MS = 4000;
const me = ref(null);
const macs = ref(null);
const sessions = reactive({}); // by Mac: a list, null when it can't say, or nothing yet
const problem = ref('');
const adding = useTemplateRef('adding');
const sharing = useTemplateRef('sharing');
const shared = ref(null); // the Mac whose sharing is open
let timer, stopped = false;

const mine = computed(() => (macs.value ?? []).filter(m => m.mine));
const others = computed(() => macs.value.filter(m => !m.mine && m.may));
const rest = computed(() => macs.value.filter(m => !m.mine && !m.may)); // only an admin is told of these
const groups = computed(() => [
  { id: 'mine', title: 'Your Macs', macs: mine.value },
  { id: 'shared', title: 'Shared with you', macs: others.value },
].filter(g => g.macs.length));
const adds = computed(() => addsMacs(me.value?.role));

async function look() {
  try {
    const list = await fetchMachines();
    await Promise.all(list.filter(m => m.open).map(async m => {
      try { sessions[m.id] = await fetchSessions(m.id); } catch {} // the last answer stays
    }));
    macs.value = list;
    problem.value = '';
  } catch (e) {
    if (/\b401\b/.test(e.message)) return navigate('/signin');
    problem.value = "The relay doesn't answer. Trying again…";
  }
}
async function again() {
  clearTimeout(timer);
  if (!document.hidden) await look();
  if (!stopped) timer = setTimeout(again, EVERY_MS);
}
const seen = () => { if (!document.hidden) again(); };
onMounted(async () => {
  try {
    me.value = (await authState()).person;
    if (!me.value) return navigate('/signin');
  } catch {} // look says so
  document.addEventListener('visibilitychange', seen);
  again();
});
onBeforeUnmount(() => {
  stopped = true;
  clearTimeout(timer);
  document.removeEventListener('visibilitychange', seen);
});

const status = m => (!m.online ? 'Offline' : !m.open ? 'Terminals not shown' : 'Online');
const why = m => (!m.online ? 'It is asleep, off, or not connected to the internet.'
  : 'On the Mac, open Fleet Terminal and choose Fleet Terminal › Use in a Browser….');
async function share(m) {
  shared.value = m;
  await nextTick();
  sharing.value.open();
}
const remove = m => async () => {
  try {
    await revokeMachine(m.id);
  } catch (e) {
    problem.value = e.message;
  }
  await look();
};
</script>

<template>
  <div class="flex min-h-screen flex-col bg-(--color-bg)">
    <header class="mx-auto flex w-full max-w-[880px] items-center justify-between gap-4 px-4 py-4 sm:px-7">
      <a href="/" class="no-underline"><BrandMark /></a>
      <a v-if="me" href="/people" class="text-sm text-(--color-muted) no-underline hover:text-(--color-text)" data-test="account">{{ ['owner', 'admin'].includes(me.role) ? 'People and account' : 'Your account' }}</a>
    </header>

    <main class="mx-auto w-full max-w-[880px] px-4 pt-4 pb-16 sm:px-7">
      <h1 class="sr-only">Macs</h1>
      <p v-if="problem" role="alert" class="mt-0 mb-4 text-sm text-(--color-danger)" data-test="problem">{{ visible(problem) }}</p>
      <template v-if="macs">
        <section v-for="g in groups" :key="g.id" class="mb-10" :data-test="`group-${g.id}`">
          <div class="mb-3 flex min-h-8 items-center justify-between gap-3">
            <h2 class="m-0 text-xl font-semibold tracking-tight">{{ g.title }}</h2>
            <button v-if="g.id === 'mine' && adds" type="button" class="btn" data-test="add" @click="adding.open()">Add a Mac</button>
          </div>
          <article v-for="m in g.macs" :key="m.id" class="mb-4 rounded-xl border border-(--color-border) bg-(--color-panel)" :data-mac="m.id" :aria-labelledby="`mac-${m.id}`">
            <div class="flex flex-wrap items-center gap-x-3 gap-y-2 px-4 py-3">
              <div class="min-w-0 flex-1 basis-52">
                <h3 :id="`mac-${m.id}`" class="m-0 truncate text-base font-semibold">{{ visible(m.label) }}</h3>
                <p class="m-0 text-xs text-(--color-muted)">
                  <span class="inline-flex items-center gap-1.5" data-test="status"><span class="dot" :class="{ on: m.open }" aria-hidden="true" />{{ status(m) }}</span><span
                    v-if="!m.mine && m.owner">, from {{ visible(m.owner.name) }}</span><span
                    v-if="m.shared?.length" data-test="shared-with">, shared with {{ visible(m.shared.join(', ')) }}</span>
                </p>
              </div>
              <div v-if="m.open" class="flex gap-2">
                <a :href="terminalsAt(m.id)" class="btn" data-test="open">Open</a>
                <a :href="newSessionAt(m.id)" class="btn btn-primary" data-test="new">New session</a>
              </div>
            </div>
            <ul v-if="m.open && sessions[m.id]?.length" class="m-0 list-none border-t border-(--color-border) p-1.5" :aria-label="`Sessions on ${visible(m.label)}`">
              <li v-for="s in sessions[m.id]" :key="s.id">
                <a :href="sessionAt(m.id, s.id)" class="session" :data-session="s.id">
                  <span class="min-w-0 flex-1 truncate">{{ visible(s.name) }}</span>
                  <span v-if="s.place && s.place !== s.name" class="max-w-[40%] truncate text-xs text-(--color-muted)">{{ visible(s.place) }}</span>
                  <span v-if="stateName(s.state)" class="state" :class="s.state" data-test="state">{{ stateName(s.state) }}</span>
                </a>
              </li>
            </ul>
            <p v-else-if="m.open && sessions[m.id]" class="m-0 border-t border-(--color-border) px-4 py-3 text-sm text-(--color-muted)">Nothing is open there.</p>
            <p v-else-if="!m.open" class="m-0 border-t border-(--color-border) px-4 py-3 text-sm text-(--color-muted)" data-test="why">{{ why(m) }}</p>
            <div v-if="m.mine" class="flex flex-wrap items-center gap-2 border-t border-(--color-border) px-4 py-2.5">
              <button type="button" class="btn" data-test="share" @click="share(m)">Who can use it</button>
              <ConfirmButton label="Remove" confirm="Remove this Mac? Browsers are cut off, and it needs a new code to come back." :action="remove(m)" />
            </div>
          </article>
        </section>

        <section v-if="!mine.length" class="mb-10 rounded-xl border border-(--color-border) bg-(--color-panel) p-5" data-test="none">
          <h2 class="m-0 mb-2 text-xl font-semibold tracking-tight">{{ adds ? 'Add your first Mac' : 'No Mac of your own here' }}</h2>
          <template v-if="adds">
            <p class="mt-0 mb-4 max-w-prose text-(--color-muted)">Then you can use its Fleet Terminal sessions from any browser, and start new ones.</p>
            <button type="button" class="btn btn-primary" data-test="add" @click="adding.open()">Add a Mac</button>
          </template>
          <p v-else class="m-0 max-w-prose text-(--color-muted)">You can use the Macs that others share with you. To add your own, ask an admin here to change your role.</p>
        </section>

        <section v-if="rest.length" data-test="rest">
          <h2 class="m-0 mb-1 text-base font-semibold">Other people's Macs</h2>
          <p class="mt-0 mb-2 text-sm text-(--color-muted)">You see these because you manage this relay. You can remove one, but not use it.</p>
          <ul class="m-0 list-none p-0">
            <li v-for="m in rest" :key="m.id" class="flex flex-wrap items-center justify-between gap-3 border-b border-(--color-border) py-2 text-sm" :data-other="m.id">
              <span>{{ visible(m.label) }} <span class="text-(--color-muted)">{{ m.owner ? visible(m.owner.name) : 'no owner' }}</span></span>
              <ConfirmButton label="Remove" confirm="Remove this Mac?" :action="remove(m)" />
            </li>
          </ul>
        </section>
      </template>
      <p v-else-if="!problem" class="text-(--color-muted)">Looking for your Macs…</p>
    </main>
    <AddMac ref="adding" :online="mine.filter(m => m.online).map(m => m.id)" @added="look" />
    <ShareMac v-if="shared" :key="shared.id" ref="sharing" :mac="shared" @changed="look" />
    <VersionFooter />
  </div>
</template>

<style scoped>
.dot { width: 0.5rem; height: 0.5rem; border-radius: 50%; background: var(--color-off); }
.dot.on { background: var(--color-ok); }
.session { display: flex; align-items: center; gap: 0.75rem; min-height: 2.25rem; padding: 0.25rem 0.625rem; border-radius: 0.5rem; color: var(--color-text); text-decoration: none; }
.session:hover { background: var(--color-panel-2); }
@media (pointer: coarse) { .session { min-height: 2.75rem; } }
.state { flex: none; font-size: 0.75rem; color: var(--color-muted); }
.state.needs { color: var(--color-warn); font-weight: 600; }
.state.failed { color: var(--color-danger); font-weight: 600; }
.state.finished { color: var(--color-accent); }
</style>
