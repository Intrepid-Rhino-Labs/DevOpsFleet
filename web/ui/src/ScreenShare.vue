<script setup>
import { onBeforeUnmount, onMounted, ref, shallowRef } from 'vue';
import RFB from '@novnc/novnc';
import { fetchMachines, fetchMe, wsUrl } from './api.js';
import { attachDebug, debugEnabled } from './screenDebug.js';
import { navigate } from './nav.js';
import ResolutionPicker from './ResolutionPicker.vue';
import SignInPanel from './SignInPanel.vue';
import { saveSignIn, saveState } from './signins.js';
import { attachTouch, clampZoom, keepPoint, zoomBox } from './screenTouch.js';
import { followKeyboard } from './termKeys.js';
import ScreenKeyboard from './ScreenKeyboard.vue';

// Browser screen share: noVNC over the relay's websockify to the Mac's Screen Sharing.
// macOS asks for a macOS account (Apple Remote Desktop auth), and a browser viewer
// always shows the console session.
const props = defineProps({ machine: { type: String, required: true } });

const screen = ref(null);
const rfb = shallowRef(null);
const state = ref('connecting'); // connecting | credentials | connected | disconnected
const message = ref('');
const consoleUser = ref('');
const label = ref(props.machine);
const picker = ref(null);
const user = ref('');
const saveNote = ref('');
// 'loading' | 'offer' | 'confirm' | 'busy' | null: the save offer shown after a sign-in that worked.
const saveStage = ref(null);
// Typed credentials the user asked to save: kept (outside Vue state) only until the Mac accepts or
// refuses them, then until they're saved or declined.
let pendingSave = null;
let offerCreds = null;
let offerState = null;
let finishSave = null;
const debugOn = debugEnabled();
// A touch screen gets its own gestures (screenTouch.js), zoom, and a keyboard.
const touch = !!window.matchMedia?.('(pointer: coarse)').matches;
const scroller = ref(null);
const keyboard = ref(null);
const typing = ref(false);
const zoom = ref(1);
const more = ref(false); // a phone's header keeps desktops, resolution and Disconnect behind More
let detachTouch = () => {};
let stopFollowing = () => {};

// Zooms the view, keeping the point (px, py) in the scroller where it is. noVNC draws into the larger box
// itself, so clicks still land where they're aimed.
function setZoom(next, px, py) {
  const box = scroller.value;
  if (!box || !screen.value) return;
  const z = clampZoom(next);
  if (z === zoom.value) return;
  const c = screen.value.querySelector('canvas');
  const size = zoomBox(z, box.clientWidth, box.clientHeight, c?.width, c?.height);
  const [w0, h0] = [screen.value.offsetWidth || box.clientWidth, screen.value.offsetHeight || box.clientHeight];
  const [w1, h1] = size || [box.clientWidth, box.clientHeight];
  const [x, y] = [px ?? box.clientWidth / 2, py ?? box.clientHeight / 2];
  const [left, top] = [keepPoint(box.scrollLeft, x, w0, w1), keepPoint(box.scrollTop, y, h0, h1)];
  zoom.value = z;
  screen.value.style.width = size ? `${w1}px` : '100%';
  screen.value.style.height = size ? `${h1}px` : '100%';
  box.scrollLeft = left;
  box.scrollTop = top;
}

function attachGestures(r) {
  detachTouch();
  if (!touch) return;
  r.focusOnClick = false; // a tap must not take focus from the keyboard's text box
  detachTouch = attachTouch(scroller.value, {
    canvas: () => screen.value?.querySelector('canvas'),
    pan: (dx, dy) => { scroller.value.scrollLeft += dx; scroller.value.scrollTop += dy; },
    pinch: (k, x, y) => {
      const at = scroller.value.getBoundingClientRect();
      setZoom(zoom.value * k, x - at.left, y - at.top);
    },
  });
}
const debugReport = ref(null);
const copied = ref(false);
let debug = null;
let debugTimer = null;

function copyReport() {
  navigator.clipboard?.writeText(JSON.stringify(debugReport.value, null, 2)).then(() => {
    copied.value = true;
    setTimeout(() => { copied.value = false; }, 1500);
  });
}

function connect() {
  state.value = 'connecting';
  message.value = '';
  const r = new RFB(screen.value, wsUrl(props.machine, 'vnc'));
  r.scaleViewport = true;
  r.resizeSession = false;
  attachGestures(r);
  if (debugOn) {
    debug?.detach();
    debug = attachDebug(r, screen.value);
    clearInterval(debugTimer);
    debugTimer = setInterval(() => { debugReport.value = debug.report(); }, 1000);
  }
  r.addEventListener('connect', () => {
    state.value = 'connected';
    if (pendingSave) offerSave();
  });
  r.addEventListener('credentialsrequired', () => { state.value = 'credentials'; });
  r.addEventListener('securityfailure', e => {
    pendingSave = null;
    message.value = e.detail?.reason || 'The Mac refused that username or password.';
  });
  r.addEventListener('disconnect', e => {
    pendingSave = null;
    dropOffer();
    state.value = 'disconnected';
    if (!message.value) message.value = e.detail?.clean ? 'Disconnected.' : 'The connection dropped.';
    rfb.value = null;
  });
  rfb.value = r;
}

function signIn(creds, { save = false } = {}) {
  if (!rfb.value) return;
  pendingSave = save ? { ...creds } : null;
  rfb.value.sendCredentials(creds);
  state.value = 'connecting';
}

// Only credentials the Mac accepted are offered for saving. Touch ID runs from the button clicks.
async function offerSave() {
  offerCreds = pendingSave;
  pendingSave = null;
  saveStage.value = 'loading'; // Save stays disabled until we know whether a passkey exists
  offerState = await saveState().catch(() => null);
  if (!offerCreds) return; // declined or disconnected meanwhile
  if (!offerState) { dropOffer(); note('Not saved: saved sign-ins are unavailable.'); return; }
  saveStage.value = 'offer';
}

function dropOffer() {
  offerCreds = offerState = finishSave = null;
  saveStage.value = null;
}

function note(text) {
  saveNote.value = text;
  setTimeout(() => { if (saveNote.value === text) saveNote.value = ''; }, 6000);
}

async function saveNow() {
  const step = saveStage.value;
  if (step !== 'offer' && step !== 'confirm') return;
  saveStage.value = 'busy';
  try {
    if (step === 'confirm') await finishSave();
    else finishSave = await saveSignIn(user.value, props.machine, offerCreds, offerState);
    if (step !== 'confirm' && finishSave) {
      saveStage.value = 'confirm'; // the new passkey needs one more Touch ID to finish
      return;
    }
    dropOffer();
    note('Sign-in saved. Next time, use Touch ID.');
  } catch (e) {
    dropOffer();
    note(`Not saved: ${e.message}`);
  }
}

// Switching desktops without a keyboard (a phone, or a Mac whose own Ctrl+←/→ switch its own desktops):
// send macOS's default shortcuts to the shared Mac. They work only while they're on in its Keyboard Shortcuts.
const CTRL = 0xffe3;
const KEYS = { left: [0xff51, 'ArrowLeft'], right: [0xff53, 'ArrowRight'], up: [0xff52, 'ArrowUp'] };
function sendCtrl(name) {
  const r = rfb.value;
  if (!r) return;
  const [sym, code] = KEYS[name];
  r.sendKey(CTRL, 'ControlLeft', true);
  r.sendKey(sym, code, true);
  r.sendKey(sym, code, false);
  r.sendKey(CTRL, 'ControlLeft', false);
}

// Leaving on purpose: put the Mac's resolution back, close the share, return to the dashboard.
// (A dropped connection stays on this page with Reconnect.)
async function disconnect() {
  message.value = 'Disconnected.';
  await picker.value?.restore();
  rfb.value?.disconnect();
  navigate('/');
}

onMounted(async () => {
  document.title = `screen · ${props.machine} · fleet`;
  if (touch) stopFollowing = followKeyboard(document.documentElement);
  connect();
  fetchMe().then(u => { user.value = u; }).catch(() => {});
  try {
    const m = (await fetchMachines()).find(x => x.id === props.machine);
    if (m) {
      label.value = m.label;
      consoleUser.value = m.system?.console_user || '';
    }
  } catch {}
});
onBeforeUnmount(() => {
  detachTouch();
  stopFollowing();
  rfb.value?.disconnect();
  clearInterval(debugTimer);
  debug?.detach();
});
defineExpose({ state, signIn, sendCtrl, setZoom, zoom });
</script>

<template>
  <div class="flex flex-col bg-(--color-bg)"
       :class="touch ? 'fixed inset-x-0 top-[var(--vv-top,0px)] h-[var(--vv-height,100dvh)]' : 'h-screen'">
    <header class="flex flex-wrap items-center gap-x-3 gap-y-2 border-b border-(--color-border) px-4 py-2 text-sm max-sm:px-3">
      <a href="/" class="text-(--color-muted) hover:text-(--color-text)">← Menu</a>
      <span class="font-semibold">{{ label }}</span>
      <span class="font-mono text-xs text-(--color-muted)" data-test="state">{{ state }}</span>
      <span v-if="consoleUser" class="font-mono text-xs text-(--color-faint) max-sm:hidden">showing {{ consoleUser }}'s screen</span>
      <span v-if="saveNote" class="text-xs text-(--color-muted)" role="status" data-test="save-note">{{ saveNote }}</span>
      <span v-if="saveStage" class="flex items-center gap-1.5 text-xs" data-test="save-offer">
        <span class="text-(--color-muted)">{{ saveStage === 'confirm' ? 'One more Touch ID to finish saving' : 'Save this sign-in?' }}</span>
        <button type="button" class="btn btn-primary" :disabled="saveStage === 'busy' || saveStage === 'loading'" data-test="save-now" @click="saveNow">
          {{ saveStage === 'confirm' ? 'Confirm with Touch ID' : saveStage === 'busy' ? 'Waiting for Touch ID…' : 'Save with Touch ID' }}
        </button>
        <button v-if="saveStage !== 'busy'" type="button" class="btn" data-test="save-skip" @click="dropOffer">Not now</button>
      </span>
      <span class="ml-auto"></span>
      <button v-if="touch && state === 'connected'" type="button" class="btn min-h-9" :aria-pressed="String(typing)" data-test="keyboard"
              @click="keyboard?.toggle()">Keyboard</button>
      <button v-if="zoom > 1" type="button" class="btn min-h-9" title="Show the whole screen" data-test="fit" @click="setZoom(1, 0, 0)">Fit</button>
      <button v-if="state === 'connected'" type="button" class="btn min-h-9 sm:hidden" :aria-expanded="String(more)" aria-controls="screen-more"
              data-test="more" @click="more = !more">More</button>
      <span v-if="state === 'connected'" id="screen-more" :class="['flex flex-wrap items-center gap-x-3 gap-y-2 max-sm:w-full', { 'max-sm:hidden': !more }]">
      <span class="flex items-center gap-1" role="group" aria-label="Desktops" data-test="desktops">
        <button type="button" class="btn" title="Previous desktop (Control-Left Arrow on the Mac)" data-test="desktop-left" @click="sendCtrl('left')">← Desktop</button>
        <button type="button" class="btn" title="Mission Control (Control-Up Arrow on the Mac)" data-test="mission-control" @click="sendCtrl('up')">All</button>
        <button type="button" class="btn" title="Next desktop (Control-Right Arrow on the Mac)" data-test="desktop-right" @click="sendCtrl('right')">Desktop →</button>
      </span>
      <ResolutionPicker ref="picker" :machine="machine" />
      <button type="button" class="btn" @click="disconnect">Disconnect</button>
      </span>
      <button v-if="state === 'disconnected'" type="button" class="btn btn-primary" @click="connect">Reconnect</button>
    </header>

    <div class="relative min-h-0 flex-1">
      <div ref="scroller" class="absolute inset-0 overflow-auto [scrollbar-width:none]" :class="{ 'touch-none': touch }" data-test="scroller">
        <div ref="screen" class="vnc-screen relative size-full"></div>
      </div>

      <SignInPanel v-if="state === 'credentials'" :machine="machine" :label="label" :console-user="consoleUser"
                   :user="user" :error="message" @submit="signIn" />

      <div v-if="debugOn && debugReport" data-test="debug"
           class="absolute right-3 bottom-3 z-10 max-h-[60vh] w-80 overflow-auto rounded-lg border border-(--color-border-strong) bg-(--color-panel-2)/95 p-3 font-mono text-[11px] shadow-xl">
        <div class="mb-2 flex items-center justify-between">
          <span class="text-(--color-accent)">debug</span>
          <button type="button" class="btn" @click="copyReport">{{ copied ? 'Copied' : 'Copy report' }}</button>
        </div>
        <pre class="m-0 whitespace-pre-wrap">{{ JSON.stringify(debugReport, null, 1) }}</pre>
      </div>

      <p v-if="state === 'disconnected' || state === 'connecting'" role="status"
         class="absolute top-1/2 left-1/2 m-0 -translate-1/2 text-sm text-(--color-muted)">
        {{ state === 'connecting' ? 'Connecting…' : message }}
      </p>
    </div>
    <ScreenKeyboard v-if="touch" ref="keyboard" :rfb="rfb" @open="on => (typing = on)" />
  </div>
</template>
