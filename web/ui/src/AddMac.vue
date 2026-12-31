<script setup>
import { computed, nextTick, ref, useTemplateRef } from 'vue';
import { approveEnrollment, findEnrollment } from './api.js';
import { visible } from './visible.js';

// Adding a Mac by the code it shows. The code alone finds it: the relay lists nobody's waiting Macs.
// online: your Macs that are connected now. One of those isn't the Mac being added, even if both have the same name.
const props = defineProps({ online: { type: Array, default: () => [] } });
const emit = defineEmits(['added']);
const box = useTemplateRef('box'), codeField = useTemplateRef('codeField'), nameField = useTemplateRef('nameField');
const code = ref(''), found = ref(null), label = ref(''), replace = ref(false), busy = ref(false), error = ref('');

const relay = window.location.origin === 'https://fleetterm.dev' ? '' : window.location.host;
const typed = computed(() => code.value.replace(/[\s-]/g, '').length === 6);

function open() {
  code.value = error.value = '';
  found.value = null;
  box.value.showModal();
}
defineExpose({ open });

async function run(fn) {
  busy.value = true;
  error.value = '';
  try {
    await fn();
  } catch (e) {
    error.value = e.message;
  } finally {
    busy.value = false;
  }
}
const find = () => run(async () => {
  const f = await findEnrollment(code.value.trim());
  found.value = f;
  label.value = f.hostname;
  replace.value = !!f.mine && !props.online.includes(f.mine.id);
  await nextTick();
  nameField.value?.focus();
});
const add = () => run(async () => {
  const f = found.value;
  const again = !!f.mine && replace.value;
  await approveEnrollment(f.request, { id: again ? f.mine.id : f.suggested_id, label: label.value.trim(), code: code.value.trim(), replace: again });
  box.value.close();
  emit('added');
});
async function back() {
  found.value = null;
  error.value = '';
  await nextTick();
  codeField.value?.focus();
}
</script>

<template>
  <dialog ref="box" aria-labelledby="add-title" class="sheet">
    <form v-if="!found" @submit.prevent="find">
      <h1 id="add-title" class="m-0 mb-3 text-lg font-semibold">Add a Mac</h1>
      <ol class="mt-0 mb-4 space-y-1.5 pl-5 text-sm">
        <li>On the Mac, open Fleet Terminal. It's at <a href="https://fleetterm.sh" target="_blank" rel="noopener" class="text-(--color-accent)">fleetterm.sh</a> if you don't have it yet.</li>
        <li>Choose <b>Fleet Terminal › Use in a Browser…</b>, then <b>Continue</b>.<template v-if="relay"> Under <b>Use another relay</b>, enter <b>{{ relay }}</b>.</template></li>
        <li>Type the code it shows:</li>
      </ol>
      <label for="mac-code" class="sr-only">Code from the Mac</label>
      <input id="mac-code" ref="codeField" v-model="code" name="code" required autofocus autocomplete="off" autocapitalize="characters" spellcheck="false" maxlength="12"
             placeholder="ABC-DEF" class="field code" :aria-describedby="error ? 'add-error' : undefined" data-test="code">
      <p v-if="error" id="add-error" role="alert" class="mt-2 mb-0 text-sm text-(--color-danger)" data-test="error">{{ visible(error) }}</p>
      <div class="mt-5 flex justify-end gap-2">
        <button type="button" class="btn" @click="box.close()">Cancel</button>
        <button type="submit" class="btn btn-primary" :disabled="busy || !typed" data-test="find">Continue</button>
      </div>
    </form>
    <form v-else @submit.prevent="add">
      <h1 id="add-title" class="m-0 mb-1 text-lg font-semibold">Is this your Mac?</h1>
      <p class="mt-0 mb-4 text-sm text-(--color-muted)" data-test="found">{{ visible(found.hostname) }}, {{ visible(found.model) }}, {{ visible(found.os) }}, user {{ visible(found.mac_user) }}</p>
      <label for="mac-name" class="mb-1 block text-sm">Name</label>
      <input id="mac-name" ref="nameField" v-model="label" name="mac-name" required maxlength="64" autocomplete="off" class="field" data-test="name">
      <label v-if="found.mine" class="mt-3 flex items-start gap-2 text-sm"><input v-model="replace" type="checkbox" class="mt-1" data-test="replace"> <span>This is {{ visible(found.mine.label) }}, which you already have: replace it</span></label>
      <p class="mt-3 mb-0 text-sm text-(--color-muted)">Only you can use it, until you let someone else.</p>
      <p v-if="error" role="alert" class="mt-2 mb-0 text-sm text-(--color-danger)" data-test="error">{{ visible(error) }}</p>
      <div class="mt-5 flex justify-end gap-2">
        <button type="button" class="btn" @click="back">Back</button>
        <button type="submit" class="btn btn-primary" :disabled="busy || !label.trim()" data-test="approve">Add this Mac</button>
      </div>
    </form>
  </dialog>
</template>

<style scoped>
.field { width: 100%; border: 1px solid var(--color-border-strong); border-radius: 0.5rem; background: var(--color-bg); color: var(--color-text); padding: 0.45rem 0.65rem; font-size: 1rem; }
.code { font: 600 1.5rem/1.3 var(--font-mono); letter-spacing: 0.08em; text-align: center; text-transform: uppercase; }
.code::placeholder { color: var(--color-faint); font-weight: 400; }
input[type='checkbox'] { accent-color: var(--color-accent); }
</style>
