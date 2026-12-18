<script setup>
import { computed } from 'vue';
import { bytes, level, pct, percent } from './format.js';

const props = defineProps({ used: Number, total: Number });
const p = computed(() => percent(props.used, props.total));
const fill = { ok: 'bg-(--color-ok)', warn: 'bg-(--color-warn)', danger: 'bg-(--color-danger)', none: '' };
</script>

<template>
  <div class="w-24">
    <div class="font-mono text-xs">{{ pct(p) }}</div>
    <div class="my-1 h-1 overflow-hidden rounded-full bg-(--color-border)" data-test="bar">
      <div v-if="p !== null" :class="['h-full rounded-full', fill[level(p)]]" :style="{ width: `${p}%` }"></div>
    </div>
    <div class="font-mono text-[11px] whitespace-nowrap text-(--color-muted)">{{ bytes(used) }} / {{ bytes(total) }}</div>
  </div>
</template>
