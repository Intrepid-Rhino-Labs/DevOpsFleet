<script setup>
import { reactive, ref } from 'vue';
import { KEYSYM, keysFromInput, keysymFor } from './screenTouch.js';

// Typing on a shared Mac from a phone: a hidden text box raises the iPhone's keyboard, and each thing typed is
// sent to the Mac as keys. A bar above it adds the keys the iPhone lacks. Ctrl, Option and Command hold for the
// next key.
const props = defineProps({ rfb: { type: Object, default: null } });
const emit = defineEmits(['open']);

// The box always holds this, so Delete on an empty box still sends an input event.
const SENTINEL = '  ';
const box = ref(null);
const open = ref(false);
const mods = reactive({ ctrl: false, alt: false, cmd: false });

const BAR = [
  { name: 'esc', label: 'Esc' }, { name: 'tab', label: 'Tab' },
  { name: 'ctrl', label: 'Ctrl', mod: true }, { name: 'alt', label: '⌥', aria: 'Option', mod: true },
  { name: 'cmd', label: '⌘', aria: 'Command', mod: true },
  { name: 'left', label: '←', aria: 'Left arrow' }, { name: 'up', label: '↑', aria: 'Up arrow' },
  { name: 'down', label: '↓', aria: 'Down arrow' }, { name: 'right', label: '→', aria: 'Right arrow' },
];

// One key, or one typed character, with whatever modifiers are held, which then let go.
function press(name) {
  const r = props.rfb;
  if (!r) return;
  const held = Object.keys(mods).filter(m => mods[m]);
  for (const m of held) r.sendKey(KEYSYM[m], null, true);
  r.sendKey(KEYSYM[name] ?? keysymFor(name), null);
  for (const m of [...held].reverse()) r.sendKey(KEYSYM[m], null, false);
  for (const m of held) mods[m] = false;
}

function reset() {
  const t = box.value;
  if (!t) return;
  t.value = SENTINEL;
  t.setSelectionRange(SENTINEL.length, SENTINEL.length);
}

function onInput(e) {
  for (const k of keysFromInput(e.inputType, e.data)) press(k);
  reset();
}

// A bar key runs when the finger lifts, and never takes focus, so the keyboard stays up.
let pressed = null;
function barDown(e, k) {
  e.preventDefault();
  pressed = k.name;
}
function barUp(e, k) {
  if (pressed !== k.name) return;
  pressed = null;
  if (k.mod) mods[k.name] = !mods[k.name];
  else press(k.name);
}

// Has to run inside the tap that asked for it: iOS raises the keyboard only then.
function show() {
  reset();
  box.value?.focus();
}
function hide() {
  box.value?.blur();
}
function setOpen(on) {
  open.value = on;
  emit('open', on);
}

defineExpose({ show, hide, toggle: () => (open.value ? hide() : show()), open, press });
</script>

<template>
  <div v-show="open" role="toolbar" aria-label="Keys for the Mac" data-test="screen-keys"
       class="flex flex-none gap-1.5 overflow-x-auto border-t border-(--color-border) bg-(--color-panel) px-1.5 pt-1.5 pb-[max(0.375rem,env(safe-area-inset-bottom))] [scrollbar-width:none] [touch-action:pan-x]">
    <button v-for="k in BAR" :key="k.name" type="button" tabindex="-1" :data-key="k.name" :aria-label="k.aria"
            :aria-pressed="k.mod ? String(mods[k.name]) : undefined"
            class="min-h-10 min-w-11 flex-none rounded-lg border border-b-2 border-(--color-border-strong) bg-(--color-panel-2) px-2.5 font-mono text-sm font-semibold select-none aria-pressed:border-transparent aria-pressed:bg-(--color-accent) aria-pressed:text-(--color-accent-ink)"
            @pointerdown="barDown($event, k)" @pointercancel="pressed = null" @pointerup="barUp($event, k)">{{ k.label }}</button>
  </div>
  <textarea ref="box" aria-label="Type on the Mac" data-test="screen-type" autocapitalize="off" autocorrect="off" autocomplete="off"
            spellcheck="false" class="fixed bottom-0 left-0 size-px resize-none border-0 p-0 text-base opacity-0"
            @input="onInput" @focus="setOpen(true)" @blur="setOpen(false)"></textarea>
</template>
