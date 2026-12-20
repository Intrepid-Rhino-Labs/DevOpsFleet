<script setup>
import { computed, ref, watch } from 'vue';
import { offloadApi } from './api.js';
import { limitsLine } from './offloadLimits.js';
import { visible } from './visible.js';
import { settled } from './offloadNotes.js';
import ConfirmButton from './ConfirmButton.vue';
import OffloadApproval from './OffloadApproval.vue';
import OffloadPlan from './OffloadPlan.vue';
import ReviewChoice from './ReviewChoice.vue';

// One leader and follower pair, and its latest run (setting up, or cleaning up after removal).
const props = defineProps({
  pair: { type: Object, required: true }, now: { type: Number, required: true },
  labels: { type: Object, default: () => ({}) }, // machine id → its name on the dashboard
  stale: { type: Boolean, default: false }, // a Mac in it has an offload from an earlier Fleet
  blocked: { type: String, default: '' }, // why it can't be updated now: a Mac of it is busy in another run
  standing: { type: Object, default: () => ({ rank: '', make: false, none: false }) }, // among its follower's leaders
  canSkip: { type: Boolean, default: false }, // its leader's Fleet can set up without Claude's review
  ownsLeader: { type: Boolean, default: false }, // so its Claude accounts can be chosen
  other: { type: String, default: '' }, // the name of a Mac in it whose offload isn't one Fleet installed
});
const emit = defineEmits(['changed']);

const STATES = {
  waiting: 'Waiting for both Macs', looking: 'Claude is looking at each Mac', planned: 'Waiting for both plans to be approved',
  'setting-up': 'Fleet is setting up', checking: "Fleet's final checks", ready: 'Ready', failed: 'Failed', cancelled: 'Cancelled',
};
// A removal runs through the same states, without Claude.
const REMOVAL = {
  looking: 'Fleet is working out what to remove on each Mac', 'setting-up': 'Fleet is cleaning up',
  checking: "Fleet's checks that the key is gone", ready: 'Cleaned up',
};
// An offload update runs through them too, without Claude, on a pair that keeps working.
const UPDATE = {
  waiting: 'Updating offload: waiting for both Macs', looking: 'Updating offload: Fleet is working out what to change',
  planned: 'Updating offload: waiting for both plans to be approved', 'setting-up': 'Updating offload',
  checking: "Updating offload: Fleet's final checks", failed: 'Offload update failed', cancelled: 'Offload update cancelled',
};
// Making this leader the follower's primary one is an update that does only that.
const PRIMARY = {
  waiting: 'Making it primary: waiting for both Macs', looking: 'Making it primary: Fleet is working out what to change',
  planned: 'Making it primary: waiting for both plans to be approved', 'setting-up': 'Making it primary',
  checking: "Making it primary: Fleet's final checks", failed: "Couldn't make it primary", cancelled: 'Making it primary was cancelled',
};
// A port the leader asked for: Fleet opens it with the relay approving, so nothing waits for you.
const FORWARD = {
  waiting: 'waiting for both Macs', looking: 'Fleet is working out what to change', planned: 'approved by the relay',
  'setting-up': 'changing the key line', checking: "Fleet's final checks",
};
const ACTIVE = ['waiting', 'looking', 'planned', 'setting-up', 'checking'];

const run = computed(() => props.pair.run);
// What the person may do with it, as the relay says: it depends on which of its Macs is theirs.
const can = action => !props.pair.can || props.pair.can.includes(action);
const active = computed(() => ACTIVE.includes(run.value.state));
const deleteAsk = computed(() => (run.value.state === 'ready' ? 'Delete it from this list?'
  : "Delete it from this list? Its cleanup didn't finish, so its key may still be on the Macs. The relay no longer lets that key in."))
const removing = computed(() => run.value.kind === 'remove');
const updating = computed(() => run.value.kind === 'update');
const promoting = computed(() => updating.value && !!run.value.primary);
const unreviewed = computed(() => run.value.kind === 'setup' && run.value.review === 'none');
const asking = computed(() => run.value.kind === 'forward');
const askText = computed(() => `Opening port ${run.value.asked} (asked for by ${name(props.pair.leader)})`);
const stateText = computed(() => {
  const r = run.value;
  if (asking.value) return ACTIVE.includes(r.state) ? `${askText.value}: ${FORWARD[r.state]}` : 'Ready';
  // An update Fleet started by itself: the relay approves its plans, so nothing waits for you.
  if (updating.value && r.auto && r.state === 'planned') return 'Updating offload: approved by the relay';
  return (removing.value && r.state !== 'ready' ? 'Removing: ' : '')
    + ((removing.value && REMOVAL[r.state]) || (promoting.value && PRIMARY[r.state]) || (updating.value && UPDATE[r.state])
      || (unreviewed.value && r.state === 'looking' && 'Fleet is working out what to change') || STATES[r.state] || visible(r.state));
});
// The last port the leader asked for that wasn't opened, and why.
const askFailed = computed(() => (asking.value && ['failed', 'cancelled'].includes(run.value.state)
  ? `Port ${run.value.asked} that ${name(props.pair.leader)} asked for wasn't opened: ${visible(run.value.why || run.value.state)}` : ''));
// What only a person at the follower can do, as the last run's checks found it: the names, then what to do for each.
const needs = computed(() => {
  const [names, ...rows] = (run.value.state === 'ready' && !props.pair.removed && run.value.needs || '').split('\n');
  return { names: visible(names), rows: rows.map(visible) };
});
const macs = computed(() => Object.entries(run.value.macs).sort(([, a], [, b]) => (a.role === 'leader' ? -1 : b.role === 'leader' ? 1 : 0)));
const waiting = computed(() => run.value.requests.filter(r => r.status === 'pending' && r.text != null));
const busy = ref(false);
// When the waiting list changes, the buttons pause for a moment, so a click meant for one request can't
// land on another that just moved under the pointer.
const settling = ref(false);
let settle;
watch(() => waiting.value.map(r => r.id).join(), () => {
  settling.value = true;
  clearTimeout(settle);
  settle = setTimeout(() => (settling.value = false), 1000);
});
const error = ref('');
const installClaude = ref(false);
const review = ref('');

async function act(fn) {
  busy.value = true;
  error.value = '';
  try {
    await fn();
    emit('changed');
  } catch (e) {
    error.value = e.message;
  } finally {
    busy.value = false;
  }
}

const decidePlan = (machine, plan, approve) => act(() => offloadApi.decidePlan(props.pair.id, run.value.id, machine, plan.digest, approve));
const decide = (r, approve) => act(() => offloadApi.decide(props.pair.id, run.value.id, r.id, r.digest, approve));
// A set-up pair with nothing waiting is one line; its details, and how it was set up, open on request.
const isSettled = computed(() => settled(props.pair));
const open = ref(false);
const record = ref(false);
const name = id => visible(props.labels[id] || id);
const day = s => (s ? new Date(s * 1000).toLocaleString([], { dateStyle: 'medium', timeStyle: 'short' }) : '');
const doneText = d => ({ 'set-up': 'set up', checked: 'checks passed' })[d] || '';

// The follower's loopback ports the pair's key may listen on, so a job there can reach the same port on the
// leader (offload run --forward). Changing them is an offload update: each Mac's plan is approved first.
const portsText = ports => (ports && ports.length ? ports.join(', ') : 'None');
const portsInput = ref('');
// Who set each port: here on the dashboard, or the leader asking for it.
const origin = p => {
  const o = (props.pair.forward_origins || {})[String(p)];
  if (!o) return 'set here';
  return o.asked ? `asked for by ${name(props.pair.leader)}, ${day(o.at)}` : `set by ${visible(o.by)}, ${day(o.at)}`;
};
const allow = computed(() => props.pair.allow_forwards || { on: false, only: [] });
const allowOn = ref(false);
const onlyInput = ref('');
watch(allow, a => { allowOn.value = a.on; onlyInput.value = a.only.join(', '); }, { immediate: true });
const forwardingError = ref('');
const forwardingChanged = computed(() => allowOn.value !== allow.value.on || onlyInput.value.trim() !== allow.value.only.join(', '));
function saveForwarding() {
  const only = parsePorts(onlyInput.value);
  if (!only) {
    forwardingError.value = 'Up to 8 different port numbers from 1024 to 65535, such as 54329, or empty for any';
    return;
  }
  forwardingError.value = '';
  act(() => offloadApi.forwarding(props.pair.id, allowOn.value, only));
}
// One setting for the leader, whose offload all its links share. Not set either way is on.
const autoUpdate = computed(() => props.pair.auto_update !== false);
const portsError = ref('');
function parsePorts(text) {
  const parts = text.split(/[\s,]+/).filter(Boolean);
  const ports = parts.map(Number);
  if (ports.length > 8 || ports.some(p => !Number.isInteger(p) || p < 1024 || p > 65535) || new Set(ports).size !== ports.length) {
    return null;
  }
  return ports.sort((a, b) => a - b);
}
function changePorts() {
  const ports = parsePorts(portsInput.value);
  if (!ports) {
    portsError.value = 'Up to 8 different port numbers from 1024 to 65535, such as 54329';
  } else if (portsText(ports) === portsText(props.pair.forwards)) {
    portsError.value = 'Those are the ports it has now';
  } else {
    portsError.value = '';
    act(() => offloadApi.update(props.pair.id, ports));
  }
}
const portsChanging = computed(() => updating.value && run.value.forwards
  && portsText(run.value.forwards) !== portsText(props.pair.forwards));
</script>

<template>
  <article class="rounded-xl border border-(--color-border) bg-(--color-panel)" :class="isSettled ? 'px-4 py-2.5' : 'p-4'" data-test="pair">
    <header class="flex flex-wrap items-center justify-between gap-2">
      <h3 class="m-0 text-base font-semibold">
        {{ name(pair.leader) }} <span class="font-normal text-(--color-muted)">sends jobs to</span> {{ name(pair.follower) }}
        <span v-if="standing.rank" class="ml-1.5 rounded bg-(--color-panel-2) px-1.5 py-0.5 text-xs font-normal text-(--color-muted)" data-test="rank">{{ standing.rank }}</span>
      </h3>
      <span class="flex items-center gap-3">
        <span class="text-sm" data-test="state"
              :class="{ 'text-(--color-ok)': run.state === 'ready' || askFailed, 'text-(--color-danger)': run.state === 'failed' && !askFailed, 'text-(--color-warn)': active }">
          {{ stateText }}
        </span>
        <span v-if="isSettled && stale && blocked && can('update')" class="text-xs text-(--color-muted)" data-test="update-blocked">Update waits: {{ blocked }}</span>
        <button v-if="isSettled && stale && can('update')" type="button" class="btn btn-primary" :disabled="busy || !!blocked" data-test="update-offload"
                :title="blocked ? `Update waits: ${blocked}` : 'A newer offload comes with this Fleet. Each Mac\'s plan is shown for you to approve first.'"
                @click="act(() => offloadApi.update(pair.id))">Update offload</button>
        <button v-else-if="isSettled && other && pair.connected && can('update')" type="button" class="btn" :disabled="busy || !!blocked" data-test="replace-offload"
                :title="blocked ? `Update waits: ${blocked}` : `${other} runs an offload Fleet didn't install, which may be newer than Fleet's. Each Mac's plan is shown for you to approve first.`"
                @click="act(() => offloadApi.update(pair.id))">Replace with Fleet's offload</button>
        <button v-if="isSettled && standing.make && pair.connected && can('primary')" type="button" class="btn" :disabled="busy || !!blocked" data-test="make-primary"
                :title="blocked ? `It waits: ${blocked}` : `Puts ${name(pair.leader)}'s Claude instructions in ${name(pair.follower)}'s ~/.claude, in place of the primary leader's. Each Mac's plan is shown for you to approve first.`"
                @click="act(() => offloadApi.primary(pair.id))">Make primary</button>
        <button v-if="isSettled" type="button" class="btn" data-test="details" :aria-expanded="open" @click="open = !open">
          {{ open ? 'Hide details' : 'Details' }}
        </button>
      </span>
    </header>

    <p v-if="pair.allowed === false && !pair.removed" class="m-0 mt-1 text-xs text-(--color-warn)" data-test="not-allowed">
      Closed: {{ name(pair.follower) }}'s owner doesn't let {{ name(pair.leader) }}'s owner offload to it. It opens again if they do.
    </p>
    <template v-if="!pair.removed && pair.allowed !== false">
      <p v-if="pair.held_for" class="m-0 mt-1 text-xs text-(--color-warn)" data-test="held">
        Closed: {{ name(pair.follower) }}'s owner limits when jobs start, and {{ name(pair.held_for) }} must be online with the latest
        Fleet{{ pair.held_for === pair.leader ? ' and offload' : '' }} to follow that. It opens by itself then.
      </p>
      <p v-if="limitsLine(pair.limits)" class="m-0 mt-1 text-xs text-(--color-muted)" data-test="limits-line">{{ limitsLine(pair.limits) }}</p>
    </template>
    <p v-if="standing.none" class="m-0 mt-1 text-xs text-(--color-warn)" data-test="no-primary">
      {{ name(pair.follower) }} has no primary leader, so its ~/.claude no longer follows any leader's instructions. Jobs still run.
    </p>
    <template v-if="isSettled">
      <p v-if="askFailed" class="m-0 mt-1 text-xs text-(--color-warn)" data-test="ask-failed">{{ askFailed }}</p>
      <p v-if="needs.names" class="m-0 mt-1 text-xs text-(--color-warn)" data-test="needs-you">
        {{ name(pair.follower) }} needs someone for: {{ needs.names }}. Jobs that don't use that still run.
      </p>
      <p v-if="other && pair.connected" class="m-0 mt-1 text-xs text-(--color-muted)" data-test="other-offload">
        {{ other }} runs an offload that isn't Fleet's copy, so Fleet leaves it alone.
      </p>
      <div v-if="open" class="mt-2 border-t border-(--color-border) pt-3" data-test="summary">
        <dl class="m-0 grid grid-cols-[max-content_1fr] gap-x-4 gap-y-1 text-sm">
          <dt class="text-(--color-muted)">Set up</dt><dd class="m-0">{{ day(run.started) }} by {{ visible(pair.by) }}</dd>
          <dt class="text-(--color-muted)">Folders</dt><dd class="m-0 font-mono text-xs leading-5">{{ pair.folders.map(visible).join(', ') }}</dd>
          <template v-if="standing.rank">
            <dt class="text-(--color-muted)">Claude instructions</dt>
            <dd class="m-0">{{ pair.shared ? 'In a folder of their own on the follower' : "In the follower's ~/.claude" }}</dd>
          </template>
          <template v-if="needs.rows.length">
            <dt class="text-(--color-muted)">Needs someone</dt>
            <dd class="m-0" data-test="needs-rows">
              <ul class="m-0 list-none space-y-1 p-0 text-xs leading-5 wrap-anywhere">
                <li v-for="(row, i) in needs.rows" :key="i">{{ row }}</li>
              </ul>
              <p class="m-0 mt-1 text-xs text-(--color-muted)">Found {{ day(run.ended) }}. The next offload update checks again.</p>
            </dd>
          </template>
          <dt class="text-(--color-muted)">Docker</dt><dd class="m-0">{{ pair.docker ? 'Jobs may use it' : 'Not used' }}</dd>
          <dt class="text-(--color-muted)">Relay access</dt><dd class="m-0">{{ pair.connected && pair.allowed !== false ? "Open, to the follower's SSH port only" : 'Closed' }}</dd>
          <dt class="text-(--color-muted)">Leader's ports</dt><dd class="m-0 text-xs leading-5" data-test="ports">
            <span v-if="!(pair.forwards || []).length">None</span>
            <span v-for="(p, i) in pair.forwards || []" :key="p"><span class="font-mono">{{ p }}</span>
              <span class="text-(--color-muted)">({{ origin(p) }})</span>{{ i < pair.forwards.length - 1 ? ', ' : '' }}</span>
          </dd>
        </dl>
        <form v-if="can('update')" class="mt-2 flex flex-wrap items-center gap-2" data-test="ports-form" @submit.prevent="changePorts">
          <label class="text-xs text-(--color-muted)" :for="`ports-${pair.id}`">Ports a job may reach on {{ name(pair.leader) }}</label>
          <input :id="`ports-${pair.id}`" v-model="portsInput" class="block w-40 rounded-md border border-(--color-border-strong) bg-(--color-bg) px-2 py-1 font-mono text-xs text-(--color-text)" spellcheck="false" placeholder="54329" data-test="ports-input">
          <button type="submit" class="btn" :disabled="busy || !!blocked" data-test="change-ports"
                  :title="blocked ? `Update waits: ${blocked}` : ''">Change ports</button>
          <span v-if="blocked" class="text-xs text-(--color-muted)" data-test="ports-blocked">Waits: {{ blocked }}</span>
        </form>
        <p v-if="portsError" class="m-0 mt-1 text-xs text-(--color-danger)" role="alert" data-test="ports-error">{{ portsError }}</p>
        <form v-if="can('forwarding')" class="mt-3 flex flex-wrap items-center gap-2" data-test="forwarding-form" @submit.prevent="saveForwarding">
          <label class="flex items-center gap-1.5 text-xs">
            <input v-model="allowOn" type="checkbox" data-test="allow-forwards"> Allow port forwarding:
            {{ name(pair.leader) }} may open a port itself, with no one approving it
          </label>
          <label class="text-xs text-(--color-muted)" :for="`only-${pair.id}`">Only these ports (optional)</label>
          <input :id="`only-${pair.id}`" v-model="onlyInput" class="block w-32 rounded-md border border-(--color-border-strong) bg-(--color-bg) px-2 py-1 font-mono text-xs text-(--color-text)" spellcheck="false" placeholder="any" data-test="allow-only">
          <button type="submit" class="btn" :disabled="busy || !forwardingChanged" data-test="save-forwarding">Save</button>
        </form>
        <p v-if="forwardingError" class="m-0 mt-1 text-xs text-(--color-danger)" role="alert" data-test="forwarding-error">{{ forwardingError }}</p>
        <p class="m-0 mt-1 text-xs text-(--color-muted)">
          With it on, any session or agent on {{ name(pair.leader) }} that runs <span class="font-mono">offload run --forward PORT</span>
          opens that port to {{ name(pair.follower) }}'s jobs. Turning it off takes away the ports it asked for, with an update you approve.
        </p>
        <p class="m-0 mt-1 text-xs text-(--color-muted)">
          Changing them runs an offload update. While a job that uses one of these ports runs, anything on
          {{ name(pair.follower) }} can reach that port on {{ name(pair.leader) }}. Leave it empty to allow none.
        </p>
        <label class="mt-3 flex items-center gap-1.5 text-xs">
          <input type="checkbox" :checked="autoUpdate" :disabled="busy || !can('auto-update')" data-test="auto-update"
                 @change="act(() => offloadApi.autoUpdate(pair.id, $event.target.checked))">
          Update {{ name(pair.leader) }}'s offload automatically when a newer one comes with Fleet
        </label>
        <p class="m-0 mt-1 text-xs text-(--color-muted)">
          This is one setting for all of {{ name(pair.leader) }}'s links, because they share its offload. With it on, the relay starts the update and approves both plans itself, and only plans that change nothing
          but offload and its entry script. Anything more waits for you, and so does an offload Fleet didn't install.
        </p>
        <p class="m-0 mt-2 text-xs text-(--color-muted)">
          {{ name(pair.leader) }} can run anything on {{ name(pair.follower) }} as that Mac's user. Removing the link ends that at once.
        </p>
        <div v-if="record" class="mt-3 grid gap-3 lg:grid-cols-2" data-test="record">
          <section v-for="[m, mac] in macs" :key="m" class="min-w-0" data-test="mac">
            <h4 class="m-0 mb-1 text-sm font-semibold">{{ name(m) }} <span class="font-normal text-(--color-muted)">· {{ mac.role }}</span></h4>
            <pre v-if="mac.note" class="m-0 mb-1.5 font-sans text-xs whitespace-pre-wrap text-(--color-muted)">{{ visible(mac.note) }}</pre>
            <OffloadPlan v-if="mac.plan" :text="mac.plan.text" :reviewer="name(pair.leader)" :unreviewed="unreviewed" />
          </section>
        </div>
        <p v-if="error" class="m-0 mt-2 text-xs text-(--color-danger)" role="alert">{{ error }}</p>
        <footer class="mt-3 flex flex-wrap items-center gap-2">
          <button type="button" class="btn" data-test="show-record" :aria-expanded="record" @click="record = !record">
            {{ record ? 'Hide how it was set up' : 'How it was set up' }}
          </button>
          <ConfirmButton v-if="can('remove')" label="Remove link" confirm="Remove it? Its relay access ends now." :action="() => act(() => offloadApi.remove(pair.id))" />
        </footer>
      </div>
    </template>

    <template v-else>
    <p class="m-0 mt-1 text-xs text-(--color-muted)">
      Folders: {{ pair.folders.map(visible).join(', ') }} · Docker {{ pair.docker ? 'allowed' : 'not used' }} · started by {{ visible(pair.by) }}
      <template v-if="pair.connected"> · relay access open</template>
    </p>
    <pre v-if="run.why" class="m-0 mt-2 font-sans text-sm whitespace-pre-wrap text-(--color-danger)" data-test="why">{{ visible(run.why) }}</pre>
    <p v-if="promoting" class="m-0 mt-2 text-xs text-(--color-muted)" data-test="primary-note">
      Puts {{ name(pair.leader) }}'s Claude instructions in {{ name(pair.follower) }}'s ~/.claude, in place of the last primary
      leader's. The other leaders' go in folders of their own. Every link keeps working.
      <template v-if="!active">It may have stopped partway: try again, or make another leader primary.</template>
    </p>
    <p v-else-if="updating" class="m-0 mt-2 text-xs text-(--color-muted)" data-test="update-note">
      Installs the offload that comes with this Fleet: on {{ name(pair.leader) }}, offload itself, then its setup of
      {{ name(pair.follower) }} for any new tools; on {{ name(pair.follower) }}, its entry script if an earlier Fleet put it
      there. The link keeps working with the offload it has{{ active ? ' until this finishes' : '' }}.
    </p>
    <p v-if="portsChanging" class="m-0 mt-2 text-xs text-(--color-warn)" data-test="ports-note">
      It also changes the ports a job may reach on {{ name(pair.leader) }} from {{ portsText(pair.forwards) }} to
      {{ portsText(run.forwards) }}: {{ name(pair.follower) }}'s plan rewrites the link's key line. While a job that uses one
      runs, anything on {{ name(pair.follower) }} can reach that port on {{ name(pair.leader) }}.
    </p>
    <p v-if="removing" class="m-0 mt-2 text-xs text-(--color-muted)">
      The relay ended this link's access when it was removed. Cleaning up takes the link's key out of the follower's
      authorized_keys, deletes it on the leader, and stops offload using the link's connection. Offload, its tools and
      job results stay.
    </p>

    <div v-if="waiting.length" class="mt-3 space-y-2" data-test="waiting">
      <h4 class="m-0 text-sm font-semibold text-(--color-warn)">{{ waiting.some(r => r.decides !== false) ? 'Waiting for you' : 'Waiting for someone else' }}</h4>
      <template v-for="r in waiting" :key="r.id">
        <OffloadApproval v-if="r.decides !== false" :request="r" :now="now" :busy="busy || settling" @decide="a => decide(r, a)" />
        <p v-else class="m-0 text-xs text-(--color-muted)" data-test="others-approval">
          {{ name(r.kind === 'relay-access' ? pair.follower : r.machine) }}'s owner has a request to decide.
        </p>
      </template>
    </div>

    <div class="mt-3 grid gap-3 lg:grid-cols-2">
      <section v-for="[m, mac] in macs" :key="m" class="min-w-0" data-test="mac">
        <h4 class="m-0 mb-1 text-sm font-semibold">
          {{ name(m) }} <span class="font-normal text-(--color-muted)">· {{ mac.role }}</span>
          <span v-if="!mac.joined" class="text-xs font-normal text-(--color-faint)"> · not here yet</span>
          <span v-if="doneText(mac.done)" class="text-xs font-normal text-(--color-ok)"> · {{ doneText(mac.done) }}</span>
        </h4>
        <pre v-if="mac.note" class="m-0 mb-1.5 font-sans text-xs whitespace-pre-wrap text-(--color-muted)">{{ visible(mac.note) }}</pre>
        <template v-if="mac.plan">
          <OffloadPlan :text="mac.plan.text" :reviewer="name(pair.leader)" :unreviewed="unreviewed" />
          <div v-if="mac.plan.status === 'pending' && run.state === 'planned' && mac.decides !== false" class="mt-2 flex gap-2" data-test="plan-buttons">
            <button type="button" class="btn btn-danger" :disabled="busy" data-test="deny-plan" @click="decidePlan(m, mac.plan, false)">Deny</button>
            <button type="button" class="btn btn-primary" :disabled="busy" data-test="approve-plan" @click="decidePlan(m, mac.plan, true)">Approve this plan</button>
          </div>
          <p v-else class="m-0 mt-1 text-xs text-(--color-muted)">Plan {{ mac.plan.status }}{{ mac.plan.status === 'pending' && mac.decides === false ? `: for ${name(m)}'s owner to decide` : '' }}</p>
        </template>
      </section>
    </div>

    <p v-if="error" class="m-0 mt-2 text-xs text-(--color-danger)" role="alert">{{ error }}</p>
    <footer class="mt-3 flex flex-wrap items-center gap-2 border-t border-(--color-border) pt-3">
      <ConfirmButton v-if="active && can('cancel')" label="Cancel" confirm="Stop it? Changes already made stay." :action="() => act(() => offloadApi.cancel(pair.id))" />
      <template v-if="!active && !pair.removed && run.state !== 'ready' && !asking && can('retry')">
        <label v-if="run.kind === 'setup' && (canSkip || ownsLeader)" class="flex max-w-full items-center gap-1.5 text-xs text-(--color-muted)">Claude's review
          <ReviewChoice v-model="review" class="min-w-0" data-test="retry-review" :leader="pair.leader" :leader-name="name(pair.leader)"
                        :owned="ownsLeader" :can-skip="canSkip" :show-skip="false" />
        </label>
        <label v-if="!updating && review !== 'none'" class="flex items-center gap-1.5 text-xs text-(--color-muted)">
          <input v-model="installClaude" type="checkbox" data-test="retry-install"> Fleet may download Claude Code
        </label>
        <button type="button" class="btn" :disabled="busy" data-test="retry" @click="act(() => offloadApi.retry(pair.id, installClaude && !updating && review !== 'none', review))">{{ promoting ? 'Try again' : updating ? 'Try the update again' : 'Start again' }}</button>
      </template>
      <ConfirmButton v-if="!pair.removed && can('remove')" label="Remove link" confirm="Remove it? Its relay access ends now."
                     :action="() => act(() => offloadApi.remove(pair.id))" />
      <ConfirmButton v-if="pair.removed && !active && pair.can?.includes('delete')" label="Delete" data-test="delete" :confirm="deleteAsk"
                     :action="() => act(() => offloadApi.delete(pair.id))" />
    </footer>
    </template>
  </article>
</template>
