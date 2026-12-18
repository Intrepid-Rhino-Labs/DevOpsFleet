<script setup>
import { reactive } from 'vue';
import { approveEnrollment, rejectEnrollment } from './api.js';
import { duration } from './format.js';
import ConfirmButton from './ConfirmButton.vue';

// Macs that ran the join script and wait for approval. Approving means typing the code the Mac
// shows; the relay checks it, so a lookalike request from someone else can't be approved by mistake.
const props = defineProps({ enrollments: { type: Array, required: true }, machines: { type: Array, default: () => [] } });
const emit = defineEmits(['changed']);

const forms = reactive({});
const form = e => (forms[e.request] ??= { id: e.suggested_id, label: e.hostname, code: '', replace: false, busy: false, error: '' });
const codeTyped = f => f.code.replace(/[\s-]/g, '').length === 6;
const existing = id => props.machines.find(m => m.id === id);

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
    <p class="m-0 mb-3 text-xs text-(--color-muted)">To approve, type the code shown on that Mac. Only approve a Mac you're setting up yourself.</p>
    <div v-for="e in enrollments" :key="e.request" data-test="pending-row"
         class="flex flex-wrap items-start gap-x-6 gap-y-3 border-t border-(--color-border) py-3 first-of-type:border-t-0">
      <div class="font-mono text-2xl tracking-widest text-(--color-accent)" data-test="code">{{ e.pairing_code }}</div>
      <div class="min-w-56 text-sm">
        <div class="font-semibold">{{ e.hostname }}</div>
        <div class="font-mono text-xs text-(--color-muted)">{{ e.model }} · {{ e.arch }} · {{ e.os }}</div>
        <div class="font-mono text-xs text-(--color-faint)">user {{ e.mac_user }} · from {{ e.ip }} · {{ duration(e.age) }} ago</div>
        <div class="font-mono text-[11px] text-(--color-faint)" :title="'Tunnel key ' + e.fingerprint">{{ e.fingerprint.slice(0, 22) }}…</div>
        <div v-if="e.mode && e.mode !== 'native'" class="mt-1 max-w-80 text-xs text-(--color-warn)" data-test="mode">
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
        <label v-if="existing(form(e).id)" class="flex items-center gap-1.5 pb-1 text-(--color-warn)">
          <input v-model="form(e).replace" type="checkbox" data-test="replace">
          Replace {{ existing(form(e).id).label }}
        </label>
        <button type="button" class="btn btn-primary" :disabled="form(e).busy || !codeTyped(form(e)) || (existing(form(e).id) && !form(e).replace)"
                data-test="approve" @click="approve(e)">Approve</button>
        <ConfirmButton label="Reject" confirm="Reject it?" :action="() => reject(e)" />
      </div>
      <p v-if="form(e).error" class="m-0 w-full text-xs text-(--color-danger)" role="alert">{{ form(e).error }}</p>
    </div>
  </section>
</template>
