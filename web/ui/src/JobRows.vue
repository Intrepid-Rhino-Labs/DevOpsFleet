<script setup>
import { jobLine } from './offloadJobs.js';

// The offload jobs a follower runs for its leaders now, one row each, like a Mac's sessions and screens.
const props = defineProps({ jobs: Array, checked: Number, sender: { type: Function, default: () => '' }, cols: Number });
const line = j => jobLine(j, props.checked);
</script>

<template>
  <tr v-if="!jobs.length" class="border-b border-(--color-border) bg-(--color-bg-term)">
    <td :colspan="cols" class="py-2.5 pl-12 text-sm text-(--color-muted)">No jobs running.</td>
  </tr>
  <tr v-for="j in jobs" :key="j.id" class="border-b border-(--color-border) bg-(--color-bg-term)" data-test="job-row">
    <td></td>
    <td :colspan="cols - 1" class="px-3 py-2 text-sm">
      <span :class="line(j).agent ? '' : 'font-mono'" :title="line(j).what">{{ line(j).what }}</span>
      <span v-if="line(j).repo" class="ml-3 font-mono text-xs text-(--color-muted)">{{ line(j).repo }}</span>
      <span v-if="sender(j)" class="ml-3 text-xs text-(--color-muted)" data-test="sent-by">{{ sender(j) }}</span>
      <span v-if="line(j).time" class="ml-3 text-xs text-(--color-faint)">{{ line(j).time }}</span>
    </td>
  </tr>
</template>
