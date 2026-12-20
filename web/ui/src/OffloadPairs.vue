<script setup>
import { computed, onBeforeUnmount, onMounted, reactive, ref, watch } from 'vue';
import { offloadApi } from './api.js';
import { busyWith, standing, whyNot } from './offloadNotes.js';
import OffloadSetup from './OffloadSetup.vue';

// Offloading pairs: a leader sends heavy jobs to a follower. The page calls each one a link; code and saved data
// say pair. Fleet's own code sets them up once each Mac's owner approves its plan. Claude only looks at each Mac and explains what it finds.
const props = defineProps({ machines: { type: Array, default: () => [] } });
const emit = defineEmits(['waiting', 'pairs']);
// Whoever owns a Mac may have it send jobs to one whose owner allows it.
const ownsAny = computed(() => props.machines.some(m => m.mine !== false));

const POLL_MS = 5000;
const pairs = ref([]);
const error = ref('');
const now = ref(Date.now() / 1000);
const adding = ref(false);
const form = reactive({ leader: '', follower: '', folders: '', docker: false, installClaude: false, review: '', busy: false, error: '' });
let poll, tick;

async function refresh() {
  try {
    pairs.value = await offloadApi.pairs();
    emit('pairs', pairs.value);
    error.value = '';
  } catch (e) {
    error.value = `Couldn't load offloading (${e.message}).`;
  }
}

onMounted(() => {
  refresh();
  poll = setInterval(refresh, POLL_MS);
  tick = setInterval(() => (now.value = Date.now() / 1000), 1000);
});
onBeforeUnmount(() => {
  clearInterval(poll);
  clearInterval(tick);
});

const ACTIVE = ['waiting', 'looking', 'planned', 'setting-up', 'checking'];

// Each role's choices, with why a Mac can't take it. A leader may have many followers, and a follower many leaders.
const labelOf = id => props.machines.find(m => m.id === id)?.label || id;
const choices = computed(() => Object.fromEntries(['leader', 'follower'].map(role => [role,
  props.machines.map(m => ({ id: m.id, label: m.label || m.id,
    why: whyNot(role, m, pairs.value, labelOf, form[role === 'leader' ? 'follower' : 'leader']) }))])));
// The chosen follower's leaders, if it has any: the new one is then shared.
const sharing = computed(() => pairs.value.filter(p => !p.removed && p.follower === form.follower).map(p => labelOf(p.leader)).join(', '));
const folders = computed(() => form.folders.split(',').map(f => f.trim()).filter(Boolean));
const folderOk = computed(() => folders.value.length > 0 && folders.value.length <= 10
  && folders.value.every(f => /^[A-Za-z0-9_][A-Za-z0-9_-]*$/.test(f) && !['library', 'applications'].includes(f.toLowerCase())));
const ready = computed(() => form.leader && form.follower && form.leader !== form.follower && folderOk.value && !form.busy);

const waitingCount = computed(() => pairs.value.reduce((n, p) => n
  + p.run.requests.filter(r => r.status === 'pending' && r.text != null && r.expires > now.value && r.decides !== false).length
  + (p.run.state === 'planned' ? Object.values(p.run.macs).filter(m => m.plan?.status === 'pending' && m.decides !== false).length : 0), 0));
watch(waitingCount, n => emit('waiting', n), { immediate: true });

const newest = (a, b) => b.created - a.created;
// A leader's pairs are listed together, newest first.
const byLeader = (a, b) => String(labelOf(a.leader)).localeCompare(String(labelOf(b.leader))) || newest(a, b);
// Removed pairs are history once their run has ended: they're kept out of the way until asked for.
const past = p => p.removed && !ACTIVE.includes(p.run.state);
const shown = computed(() => pairs.value.filter(p => !past(p)).sort(byLeader));
const removed = computed(() => pairs.value.filter(past).sort(newest));
const showRemoved = ref(false);
// A Mac in the pair has an offload from an earlier Fleet, so the pair can be updated.
// Why this pair can't be updated now: one of its Macs is busy in another pair's run.
const blocked = p => {
  for (const id of [p.leader, p.follower]) {
    const doing = busyWith(id, pairs.value, p);
    if (doing) return `${labelOf(id)} is ${doing}`;
  }
  return '';
};
const stale = p => props.machines.some(m => (m.id === p.leader || m.id === p.follower) && m.offload_stale === true);
// The name of a Mac in the pair whose offload isn't one Fleet installed, such as one from a checkout.
const other = p => { const m = props.machines.find(x => (x.id === p.leader || x.id === p.follower) && x.offload_other === true); return m ? (m.label || m.id) : ''; };
// A leader with an earlier Fleet would start Claude whatever was chosen.
const canSkip = computed(() => props.machines.find(m => m.id === form.leader)?.offload_no_review === true);
watch(canSkip, can => { if (!can) form.review = ''; });
const labels = computed(() => Object.fromEntries(props.machines.map(m => [m.id, m.label || m.id])));

async function start() {
  form.busy = true;
  form.error = '';
  try {
    await offloadApi.create({ leader: form.leader, follower: form.follower, folders: folders.value, docker: form.docker,
      install_claude: form.installClaude && !form.review, ...(form.review && { review: form.review }) });
    adding.value = false;
    form.leader = form.follower = '';
    await refresh();
  } catch (e) {
    form.error = e.message;
  } finally {
    form.busy = false;
  }
}
</script>

<template>
  <section class="mb-6" data-test="offload">
    <div class="mb-2 flex items-baseline justify-between gap-2">
      <h2 class="m-0 text-lg font-semibold">Offloading</h2>
      <button v-if="!adding && ownsAny" type="button" class="btn" data-test="add" @click="adding = true">Link two Macs</button>
    </div>
    <p v-if="error" role="alert" class="m-0 mb-2 text-sm text-(--color-danger)">{{ error }}</p>

    <form v-if="adding" class="mb-3 rounded-xl border border-(--color-border) bg-(--color-panel) p-4 text-sm" data-test="new-pair" @submit.prevent="start">
      <div class="flex flex-wrap gap-4">
        <label v-for="role in ['leader', 'follower']" :key="role" class="text-xs text-(--color-muted)">
          {{ role === 'leader' ? 'Leader (sends jobs)' : 'Follower (runs them)' }}
          <select v-model="form[role]" :data-test="role"
                  class="mt-1 block min-w-52 rounded-md border border-(--color-border-strong) bg-(--color-bg) px-2 py-1 text-(--color-text)">
            <option value="" disabled>Choose a Mac</option>
            <option v-for="c in choices[role]" :key="c.id" :value="c.id" :disabled="!!c.why">{{ c.label }}{{ c.why ? ` (${c.why})` : '' }}</option>
          </select>
        </label>
        <label class="text-xs text-(--color-muted)">Folders in the leader's home folder that may be copied
          <input v-model="form.folders" data-test="folders" spellcheck="false" placeholder="projects, code"
                 class="mt-1 block w-64 rounded-md border border-(--color-border-strong) bg-(--color-bg) px-2 py-1 font-mono text-(--color-text)">
          <span v-if="!folderOk && form.folders.trim()" class="text-(--color-danger)">Names of folders, separated by commas</span>
        </label>
        <label class="text-xs text-(--color-muted)">Claude's review
          <select v-model="form.review" data-test="review"
                  class="mt-1 block min-w-52 rounded-md border border-(--color-border-strong) bg-(--color-bg) px-2 py-1 text-(--color-text)">
            <option value="">Claude on the leader</option>
            <option value="none" :disabled="!canSkip">No review{{ form.leader && !canSkip ? ' (update Fleet on the leader first)' : '' }}</option>
          </select>
        </label>
      </div>
      <div class="mt-3 flex flex-col gap-1.5">
        <label class="flex items-center gap-1.5 text-xs"><input v-model="form.docker" type="checkbox" data-test="docker"> Jobs may use Docker</label>
        <label v-if="!form.review" class="flex items-center gap-1.5 text-xs"><input v-model="form.installClaude" type="checkbox" data-test="install-claude">
          Fleet may download its own copy of Claude Code (about 400 MB) if the leader doesn't have the tested version</label>
      </div>
      <p class="m-0 mt-3 text-xs text-(--color-muted)" data-test="review-note">
        <template v-if="form.review">Claude isn't used. You read each Mac's steps without its notes.</template>
        <template v-else>Claude runs on the leader to look and explain, signed in as that Mac's user, for up to about $3 and 15 minutes.
        The limit is approximate. Claude never changes anything.</template>
        Fleet's own code makes each change after each Mac's owner approves its plan.
      </p>
      <p class="m-0 mt-2 text-xs text-(--color-warn)" data-test="trust">
        The leader will be able to run anything on the follower as that Mac's user, and read what that user can.
        Link only Macs you trust that way. A follower that holds Fleet's admin key is refused.
      </p>
      <p v-if="form.follower && sharing" class="m-0 mt-2 text-xs text-(--color-muted)" data-test="sharing">
        {{ labelOf(form.follower) }} already runs jobs for {{ sharing }}, so this leader will be a shared one: its Claude instructions
        go in a folder of their own there, not in ~/.claude. They share its job slots, first come first served.
      </p>
      <p v-if="form.error" class="m-0 mt-2 text-xs text-(--color-danger)" role="alert">{{ form.error }}</p>
      <div class="mt-3 flex gap-2">
        <button type="submit" class="btn btn-primary" :disabled="!ready" data-test="start">Start setup</button>
        <button type="button" class="btn" @click="adding = false">Cancel</button>
      </div>
    </form>

    <p v-if="!shown.length && !adding" class="m-0 text-sm text-(--color-muted)">No Macs are linked.</p>
    <div class="space-y-2">
      <OffloadSetup v-for="p in shown" :key="p.id + p.run.id" :pair="p" :now="now" :labels="labels" :stale="stale(p)" :standing="standing(p, pairs)" :other="other(p)" :can-skip="machines.some(m => m.id === p.leader && m.offload_no_review === true)" :blocked="blocked(p)" @changed="refresh" />
    </div>
    <template v-if="removed.length">
      <button type="button" class="btn mt-3" data-test="show-removed" :aria-expanded="showRemoved" @click="showRemoved = !showRemoved">
        {{ showRemoved ? 'Hide removed links' : `Removed links (${removed.length})` }}
      </button>
      <div v-if="showRemoved" class="mt-2 space-y-2">
        <OffloadSetup v-for="p in removed" :key="p.id + p.run.id" :pair="p" :now="now" :labels="labels" @changed="refresh" />
      </div>
    </template>
  </section>
</template>
