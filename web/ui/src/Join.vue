<script setup>
import { computed, onMounted, ref } from 'vue';

// Public page: how to add a Mac to this fleet. Nothing here is secret; the Mac still has to be
// added on the dashboard, with the code it shows, by someone who may add Macs.
const release = ref(null);
const missing = ref(false);
const copied = ref(false);
const origin = window.location.origin;
const command = computed(() => `curl -fsSL ${origin}/join.sh | bash`);

onMounted(async () => {
  try {
    const res = await fetch('/release.json', { cache: 'no-store' });
    if (!res.ok) throw new Error();
    release.value = await res.json();
  } catch {
    missing.value = true;
  }
});

async function copy() {
  try {
    await navigator.clipboard.writeText(command.value);
    copied.value = true;
    setTimeout(() => { copied.value = false; }, 1500);
  } catch {}
}
</script>

<template>
  <div class="min-h-screen bg-(--color-bg)">
    <main class="mx-auto max-w-2xl px-4 py-10 sm:px-7">
      <a href="/" class="mb-8 flex items-center gap-2.5 font-mono text-base font-semibold tracking-wide">
        <span class="grid size-6.5 place-items-center rounded-md bg-(--color-accent) text-xs font-extrabold text-(--color-accent-ink)">&gt;_</span>
        fleet
      </a>
      <h1 class="mt-0 mb-2 text-3xl font-semibold tracking-tight">Add a Mac to the fleet</h1>
      <p class="mt-0 mb-8 text-(--color-muted)">
        Fleet keeps a secure tunnel from the Mac to this fleet, so its owner can open terminals and share its screen from
        the dashboard. The Mac joins only once someone who may add Macs types the code it shows. It's then theirs.
      </p>

      <p v-if="missing" class="rounded-lg border border-(--color-warn)/40 px-4 py-3 text-sm text-(--color-warn)" data-test="no-release">
        There's no Fleet release to install yet.
      </p>

      <template v-else>
        <h2 class="mb-2 text-base font-semibold">On the Mac, run this in Terminal</h2>
        <div class="mb-2 flex items-stretch gap-2">
          <pre class="m-0 flex-1 overflow-x-auto rounded-lg border border-(--color-border-strong) bg-(--color-panel) px-4 py-3 font-mono text-sm" data-test="command">{{ command }}</pre>
          <button type="button" class="btn" @click="copy">{{ copied ? 'Copied' : 'Copy' }}</button>
        </div>
        <p class="mt-0 mb-8 text-xs text-(--color-muted)">
          It downloads Fleet<span v-if="release"> {{ release.version }}</span>, checks its checksum, signature and Apple notarization,
          installs it in Applications and opens it.
        </p>

        <h2 class="mb-2 text-base font-semibold">Then</h2>
        <ol class="mt-0 mb-8 space-y-2 pl-5 text-sm text-(--color-text)">
          <li>Fleet asks you to turn on <b>Remote Login</b> and <b>Screen Sharing</b> (System Settings › General › Sharing).</li>
          <li>Click <b>Join</b>. Fleet shows a six-character code.</li>
          <li>On the dashboard, under <b>Waiting to join</b>, type <b>that code</b> for this Mac and add it. It's then yours: only you can use it until you let others.</li>
          <li>Fleet asks macOS to keep it running in the background. Allow it if asked (Login Items).</li>
        </ol>

        <h2 class="mb-2 text-base font-semibold">Good to know</h2>
        <ul class="mt-0 mb-8 space-y-2 pl-5 text-sm">
          <li>Needs macOS 13 or later, on Apple silicon or Intel.</li>
          <li>Fleet runs while someone is logged in to the Mac. For a Mac that should stay reachable after a restart, turn on
            automatic login (System Settings › Users &amp; Groups).</li>
          <li>Screen sharing shows whoever is logged in at the Mac.</li>
          <li>To remove: Fleet menu › <b>Leave fleet</b>, delete Fleet from Applications, and remove the Mac on the dashboard (⋯ › Remove from fleet).</li>
        </ul>

        <details v-if="release" class="text-sm" data-test="manual">
          <summary class="cursor-pointer font-semibold">Install by hand instead</summary>
          <ol class="mt-3 space-y-2 pl-5">
            <li>Download <a class="text-(--color-accent) underline" :href="release.url">Fleet {{ release.version }}</a>.</li>
            <li>Check it: <code class="font-mono text-xs">shasum -a 256 ~/Downloads/Fleet-{{ release.version }}.zip</code> should print
              <code class="font-mono text-xs break-all" data-test="sha">{{ release.sha256 }}</code>.</li>
            <li>Unzip it, move Fleet to Applications, open it.</li>
          </ol>
        </details>
      </template>
    </main>
  </div>
</template>
