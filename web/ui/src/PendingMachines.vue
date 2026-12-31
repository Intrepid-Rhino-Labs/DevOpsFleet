<script setup>
import { inject, reactive, ref } from 'vue';
import { approveEnrollment, rejectEnrollment } from './api.js';
import { duration } from './format.js';
import { ownerName } from './rights.js';
import ConfirmButton from './ConfirmButton.vue';

// Macs that ran the join script and wait for approval. Approving means typing the code the Mac shows, which the
// relay doesn't tell anyone: whoever approves a Mac owns it. Only admins turn one down, as it may be someone else's.
const props = defineProps({ enrollments: { type: Array, required: true }, machines: { type: Array, default: () => [] } });
const emit = defineEmits(['changed']);
const isAdmin = inject('isAdmin', ref(true));

const forms = reactive({});
const form = e => (forms[e.request] ??= { id: e.suggested_id, label: e.hostname, code: '', replace: false, busy: false, error: '' });
const codeTyped = f => f.code.replace(/[\s-]/g, '').length === 6;
const existing = id => props.machines.find(m => m.id === id);
// Only its owner can put another Mac in a Mac's place.
const taken = id => { const m = existing(id); return !!m && m.mine === false; };

async function approve(e) {
  const f = form(e);
  f.busy = true;
  f.error = '';
  try {
    await approveEnrollment(e.request, { id: f.id.trim(), label: f.label.trim(), code: f.code.trim(), replace: f.replace });
    delete forms[e.request];
    emit('changed');
  } catch (err) {
    f.error = err.message;
  } finally {
    f.busy = false;
  }
}

async function reject(e) {
  await rejectEnrollment(e.request).catch(() => {});
  delete forms[e.request];
  emit('changed');
}
</script>

<template>
  <section class="mb-6 rounded-xl border border-(--color-warn)/40 bg-(--color-panel) p-4" data-test="pending">
    <h2 class="m-0 mb-1 text-sm font-semibold">Waiting to join</h2>
    <p class="m-0 mb-3 text-xs text-(--color-muted)">To add a Mac you're setting up, type the code it shows. It's then yours: only you can use it until you allow someone else.</p>
    <div v-for="e in enrollments" :key="e.request" data-test="pending-row"
         class="flex flex-wrap items-start gap-x-6 gap-y-3 border-t border-(--color-border) py-3 first-of-type:border-t-0">
      <div class="min-w-56 text-sm">
        <div class="font-semibold">{{ e.hostname }}</div>
        <div class="font-mono text-xs text-(--color-muted)">{{ e.model }} · {{ e.arch }} · {{ e.os }}</div>
        <div class="font-mono text-xs text-(--color-faint)">user {{ e.mac_user }} · from {{ e.ip }} · {{ duration(e.age) }} ago</div>
        <div class="font-mono text-[11px] text-(--color-faint)" :title="'Tunnel key ' + e.fingerprint">{{ e.fingerprint.slice(0, 22) }}…</div>
        <div v-if="e.mode === 'terminals'" class="mt-1 max-w-80 text-xs text-(--color-muted)" data-test="mode">Shares only its Fleet Terminal, and only with whoever adds it.</div>
        <div v-else-if="e.mode && e.mode !== 'native'" class="mt-1 max-w-80 text-xs text-(--color-warn)" data-test="mode">
          {{ e.mode === 'both' ? 'Terminal and screen, and runs agents\' containers.' : 'Runs agents\' containers only (no terminal or screen).' }}
          Its owner can read everything those containers hold, so approve only a Mac whose owner the team trusts.
        </div>
      </div>
      <div class="flex flex-wrap items-end gap-2 text-xs">
        <label class="text-(--color-muted)">Id
          <input v-model="form(e).id" data-test="id" class="mt-1 block w-36 rounded-md border border-(--color-border-strong) bg-(--color-bg) px-2 py-1 font-mono text-(--color-text)">
        </label>
        <label class="text-(--color-muted)">Name
          <input v-model="form(e).label" data-test="label" class="mt-1 block w-44 rounded-md border border-(--color-border-strong) bg-(--color-bg) px-2 py-1 text-(--color-text)">
        </label>
        <label class="text-(--color-muted)">Code on the Mac
          <input v-model="form(e).code" data-test="typed-code" autocomplete="off" spellcheck="false" placeholder="XXX-XXX"
                 class="mt-1 block w-28 rounded-md border border-(--color-border-strong) bg-(--color-bg) px-2 py-1 font-mono uppercase text-(--color-text)">
        </label>
        <p v-if="taken(form(e).id)" class="m-0 pb-1 text-(--color-warn)" data-test="taken">
          {{ existing(form(e).id).label }} has that id and belongs to {{ ownerName(existing(form(e).id)) || 'nobody' }}: choose another
        </p>
        <label v-else-if="existing(form(e).id)" class="flex items-center gap-1.5 pb-1 text-(--color-warn)">
          <input v-model="form(e).replace" type="checkbox" data-test="replace">
          Replace {{ existing(form(e).id).label }}
        </label>
        <button type="button" class="btn btn-primary" :disabled="form(e).busy || !codeTyped(form(e)) || taken(form(e).id) || (existing(form(e).id) && !form(e).replace)"
                data-test="approve" @click="approve(e)">Add it</button>
        <ConfirmButton v-if="isAdmin" label="Reject" confirm="Reject it?" :action="() => reject(e)" />
      </div>
      <p v-if="form(e).error" class="m-0 w-full text-xs text-(--color-danger)" role="alert">{{ form(e).error }}</p>
    </div>
  </section>
</template>
