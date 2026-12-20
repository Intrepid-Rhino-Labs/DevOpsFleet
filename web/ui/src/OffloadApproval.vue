<script setup>
import { computed, ref } from 'vue';
import { hasHidden, visible } from './visible.js';

// One request from a Mac to take a step that asks again. An approval works once, for exactly this text.
const props = defineProps({
  request: { type: Object, required: true }, // id, machine, kind, digest, expires, text
  now: { type: Number, required: true }, // seconds
  busy: Boolean,
});
const emit = defineEmits(['decide']);

const LONG = 600;
const LINES = 20;
const opened = ref(false);

const left = computed(() => Math.max(0, Math.floor(props.request.expires - props.now)));
const expired = computed(() => left.value <= 0);
const lines = t => t.split('\n').length;
const parsed = computed(() => {
  try {
    return JSON.parse(props.request.text);
  } catch {
    return null;
  }
});
// What the step will use, field by field, so quotes aren't shown escaped. The exact text is below it.
const fields = computed(() => {
  const p = parsed.value;
  if (!p || typeof p !== 'object') return null;
  const f = props.request.kind === 'relay-access' ? { key: p.key, port: p.port } : p.input;
  return f && typeof f === 'object' ? Object.entries(f).map(([k, v]) => [k, typeof v === 'string' ? v : JSON.stringify(v)]) : null;
});
// Long text, or text with many lines that could sit out of sight, must be opened in full before approving.
const long = computed(() => {
  const t = props.request.text || '';
  return t.length > LONG || lines(t) > LINES || (fields.value || []).some(([, v]) => lines(v) > LINES);
});
const cut = t => {
  if (!long.value || opened.value) return t;
  const short = t.split('\n').slice(0, LINES).join('\n');
  return short.length > LONG ? short.slice(0, LONG) + '…' : short === t ? t : short + '\n…';
};
// Hidden characters count whether they're in the text itself or written as JSON escapes.
const hidden = computed(() => hasHidden(props.request.text) || (fields.value || []).some(([k, v]) => hasHidden(k) || hasHidden(v)));
const title = computed(() => {
  if (props.request.kind === 'relay-access') return 'Open relay access for the link\'s key';
  const tool = parsed.value?.tool || '';
  return { 'fleet:make_pair_key': "Make the link's key", 'fleet:allow_pair_key': "Allow the leader's key" }[tool] || visible(tool);
});
const clock = s => `${Math.floor(s / 60)}:${String(s % 60).padStart(2, '0')}`;
</script>

<template>
  <div class="rounded-lg border border-(--color-warn)/50 bg-(--color-panel-2) p-3" data-test="approval">
    <div class="flex flex-wrap items-baseline justify-between gap-2">
      <div>
        <span class="font-semibold">{{ title }}</span>
        <span class="ml-2 text-xs text-(--color-muted)">on {{ visible(request.machine) }}</span>
      </div>
      <span class="font-mono text-xs" :class="expired ? 'text-(--color-danger)' : 'text-(--color-warn)'" data-test="left"
            aria-live="off">{{ expired ? 'expired' : clock(left) + ' left' }}</span>
    </div>
    <p v-if="request.kind === 'relay-access' && parsed" class="m-0 mt-1 text-xs text-(--color-muted)">
      Lets this key reach only the follower's SSH port, {{ visible(parsed.port) }}, on the relay.
    </p>
    <p v-else-if="parsed?.reason" class="m-0 mt-1 text-xs text-(--color-muted)">{{ visible(parsed.reason) }}</p>
    <p v-if="hidden" class="m-0 mt-1 text-xs text-(--color-danger)" role="alert" data-test="hidden">
      This request has hidden or direction-changing characters, shown below as ⟨U+…⟩ codes. Deny it unless you know why.
    </p>
    <dl v-if="fields" class="m-0 mt-2 grid max-h-96 grid-cols-[max-content_1fr] gap-x-3 gap-y-1 overflow-auto rounded-md bg-(--color-bg) p-2 text-xs"
        data-test="text">
      <template v-for="[k, v] in fields" :key="k">
        <dt class="text-(--color-faint)">{{ visible(k) }}</dt>
        <dd class="m-0 min-w-0"><pre class="m-0 font-mono whitespace-pre-wrap break-all">{{ visible(cut(v)) }}</pre></dd>
      </template>
    </dl>
    <pre v-else class="m-0 mt-2 max-h-96 overflow-auto rounded-md bg-(--color-bg) p-2 font-mono text-xs whitespace-pre-wrap break-all"
         data-test="text">{{ visible(cut(request.text || '')) }}</pre>
    <details class="mt-1 text-xs text-(--color-faint)" data-test="raw">
      <summary class="cursor-pointer">Exact text you approve</summary>
      <pre class="m-0 mt-1 font-mono whitespace-pre-wrap break-all">{{ visible(cut(request.text || '')) }}</pre>
    </details>
    <button v-if="long && !opened" type="button" class="btn mt-1.5" data-test="open" @click="opened = true">
      Show all of it ({{ request.text.length }} characters) before deciding
    </button>
    <div class="mt-2 flex items-center gap-2">
      <button type="button" class="btn btn-danger" :disabled="busy || expired" data-test="deny" @click="emit('decide', false)">Deny</button>
      <button type="button" class="btn btn-primary" :disabled="busy || expired || (long && !opened)" data-test="approve"
              @click="emit('decide', true)">Approve once</button>
    </div>
  </div>
</template>
