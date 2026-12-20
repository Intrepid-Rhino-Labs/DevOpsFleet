<script setup>
import { computed } from 'vue';
import { visible } from './visible.js';

// One Mac's plan: the steps Fleet's own code will take, and what Claude says about that Mac. Claude never
// makes a change, but what it says comes from files on the Mac, so it's shown as its words, not as fact.
// reviewer names the leader: a follower doesn't run Claude, so the leader's Claude reviews its facts.
const props = defineProps({ text: { type: String, required: true }, reviewer: { type: String, default: '' },
  unreviewed: { type: Boolean, default: false } }); // a person chose to set up without Claude's review

const NAMES = {
  install_offload: 'Install offload', install_entry: "Install offload's entry script", make_pair_key: "Make the link's key",
  request_relay_access: 'Open relay access', write_file: 'Write a settings file', offload: 'Run offload',
  set_primary: 'Set the primary leader',
  allow_pair_key: "Allow the leader's key", update_entry: "Update offload's entry script", remove_pair_key: "Take out the leader's key", delete_pair_key: "Delete the link's key",
};

// Fleet's facts about a follower, as its agent sent them, in one line, and its tools.
const facts = computed(() => {
  const f = plan.value?.facts;
  if (!f || typeof f !== 'object' || Array.isArray(f)) return null;
  const num = v => (Number.isFinite(v) ? v : null);
  const parts = [
    f.chip === 'arm64' ? 'Apple silicon' : f.chip === 'amd64' ? 'Intel' : typeof f.chip === 'string' ? f.chip : null,
    typeof f.macos === 'string' ? `macOS ${f.macos}` : null,
    num(f.cpus) && `${f.cpus} CPUs`, num(f.memory_gb) && `${f.memory_gb} GB memory`, num(f.disk_free_gb) && `${f.disk_free_gb} GB free`,
  ].filter(Boolean);
  const tools = f.tools && typeof f.tools === 'object' ? Object.entries(f.tools).map(([k, v]) => `${k} ${v}`) : [];
  const missing = Array.isArray(f.missing_tools) ? f.missing_tools.filter(x => typeof x === 'string') : [];
  return { line: parts.join(' · '), tools: tools.join(', '), missing: missing.join(', ') };
});

const plan = computed(() => {
  try {
    const p = JSON.parse(props.text);
    return Array.isArray(p.steps) ? p : null;
  } catch {
    return null;
  }
});
</script>

<template>
  <div class="text-sm" data-test="plan">
    <pre v-if="!plan" class="m-0 font-mono text-xs whitespace-pre-wrap break-all text-(--color-warn)">This plan can't be read. As sent:
{{ visible(text) }}</pre>
    <template v-else>
      <ol class="m-0 list-none space-y-2 p-0">
        <li v-for="(s, i) in plan.steps" :key="i" class="rounded-lg border border-(--color-border) p-2.5" data-test="step">
          <div class="flex flex-wrap items-baseline gap-2">
            <span class="font-mono text-xs text-(--color-faint)">{{ i + 1 }}.</span>
            <span class="font-semibold">{{ NAMES[s.step] || visible(s.step) }}</span>
            <span v-if="s.asks_again" class="rounded bg-(--color-warn)/15 px-1.5 text-xs text-(--color-warn)" data-test="asks-again">asks you again</span>
            <span v-if="s.after_both_macs_are_set_up" class="rounded bg-(--color-panel-2) px-1.5 text-xs text-(--color-muted)">after both Macs are set up</span>
          </div>
          <p class="m-0 mt-1 text-xs text-(--color-muted)">{{ visible(s.why) }}</p>
          <dl class="m-0 mt-1.5 grid grid-cols-[max-content_1fr] gap-x-3 gap-y-1 text-xs">
            <template v-for="(v, k) in s.input" :key="k">
              <dt class="text-(--color-faint)">{{ visible(k) }}</dt>
              <dd class="m-0 min-w-0"><pre class="m-0 font-mono whitespace-pre-wrap break-all" data-test="input">{{ visible(v) }}</pre></dd>
            </template>
          </dl>
        </li>
      </ol>
      <p v-if="!plan.steps.length" class="m-0 text-xs text-(--color-muted)" data-test="no-steps">Nothing to change on this Mac.</p>
      <section v-if="facts" class="mt-3 rounded-lg border border-(--color-border) p-2.5" data-test="facts">
        <h4 class="m-0 mb-1 text-xs font-semibold text-(--color-muted)">Facts about this Mac</h4>
        <p v-if="!unreviewed" class="m-0 mb-1.5 text-[11px] text-(--color-faint)" data-test="reviewed-by">
          Claude doesn't run here: {{ reviewer ? `${visible(reviewer)}'s` : "the leader's" }} Claude reviews this Mac in its notes.
        </p>
        <p v-if="facts.line" class="m-0 text-xs">{{ visible(facts.line) }}</p>
        <p v-if="facts.tools" class="m-0 mt-1 text-xs text-(--color-muted)">Tools: {{ visible(facts.tools) }}</p>
        <p v-if="facts.missing" class="m-0 mt-1 text-xs text-(--color-warn)">Missing: {{ visible(facts.missing) }}</p>
      </section>
      <p v-if="unreviewed" class="m-0 mt-3 text-xs text-(--color-warn)" data-test="unreviewed">Claude didn't review this. Read each step before you approve it.</p>
      <section v-if="plan.claude_says" class="mt-3 rounded-lg border border-dashed border-(--color-border-strong) p-2.5" data-test="claude-says">
        <h4 class="m-0 mb-1 text-xs font-semibold text-(--color-muted)">Claude says</h4>
        <p class="m-0 mb-1.5 text-[11px] text-(--color-faint)">From what Claude read on this Mac. It can be wrong, and files it read could try to mislead it.</p>
        <pre class="m-0 font-sans text-xs whitespace-pre-wrap">{{ visible(plan.claude_says) }}</pre>
      </section>
    </template>
  </div>
</template>
