<script setup>
import { computed } from 'vue';
import { load, loadLevel, loadRatios } from './format.js';

// 1, 5 and 15-minute load as a ratio of hardware threads, each with its own bar (full at 1.00).
const props = defineProps({ load: Array, threads: Number });
const r = computed(() => loadRatios(props.load, props.threads));
const fill = { ok: 'bg-(--color-ok)', warn: 'bg-(--color-warn)', danger: 'bg-(--color-danger)', none: '' };
const text = { ok: 'text-(--color-text)', warn: 'text-(--color-warn)', danger: 'text-(--color-danger)', none: '' };
const title = computed(() => (r.value === null ? '' :
  `Load average (1, 5, 15 min): ${load(props.load)} across ${props.threads} hardware threads. 1.00 = full capacity.`));
</script>

<template>
  <!-- Same three lines and spacing as UsageBar, so the bars line up across the row. -->
  <div class="w-32" :title="title" data-test="load">
    <div v-if="r" class="grid grid-cols-3 gap-2">
      <div v-for="(x, i) in r" :key="i" data-test="load-column">
        <div class="font-mono text-xs" :class="text[loadLevel(x)]" data-test="load-value">{{ x.toFixed(2) }}</div>
        <div class="my-1 h-1 overflow-hidden rounded-full bg-(--color-border)" data-test="bar">
          <div :class="['h-full rounded-full', fill[loadLevel(x)]]" :style="{ width: `${Math.min(100, x * 100)}%` }"></div>
        </div>
      </div>
    </div>
    <template v-else>
      <div class="font-mono text-xs">—</div>
      <div class="my-1 h-1 rounded-full bg-(--color-border)" data-test="bar"></div>
    </template>
    <div class="font-mono text-[11px] whitespace-nowrap text-(--color-muted)">
      {{ r ? `1/5/15 (${threads} threads)` : '' }}&nbsp;
    </div>
  </div>
</template>
