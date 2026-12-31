<script setup>
import { onlyTerminals } from './product.js';
const terminals = onlyTerminals();
</script>

<template>
  <span class="flex items-center gap-2.5 text-base font-semibold" :class="terminals ? '' : 'font-mono tracking-wide'">
    <span class="grid size-6.5 place-items-center rounded-md bg-(--color-accent) font-mono text-xs font-extrabold text-(--color-accent-ink)" aria-hidden="true">&gt;_</span>
    {{ terminals ? 'Fleet Terminal' : 'fleet' }}
  </span>
</template>
