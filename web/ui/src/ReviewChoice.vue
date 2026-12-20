<script setup>
import { computed, ref, watch } from 'vue';
import { offloadApi } from './api.js';
import { visible } from './visible.js';

// Who reviews a setup: one of the Claude accounts signed in on the leader, or nobody. '' is the one its plain claude
// uses. The relay tells only the leader's owner which accounts there are; anyone else can still choose no review.
const props = defineProps({
  leader: { type: String, default: '' },
  leaderName: { type: String, default: 'the leader' },
  owned: { type: Boolean, default: false }, // the leader is this person's
  canSkip: { type: Boolean, default: false }, // the leader's Fleet can set up without a review
  showSkip: { type: Boolean, default: true }, // say why not, when it can't
});
const choice = defineModel({ type: String, default: '' });

const accounts = ref([]);
const loading = ref(false);
let asked = 0;
watch(() => [props.leader, props.owned], async ([leader, owned]) => {
  const mine = ++asked; // an answer for a leader chosen before this one is dropped
  accounts.value = [];
  choice.value = '';
  loading.value = !!(leader && owned);
  if (!loading.value) return;
  let got = [];
  try {
    got = await offloadApi.accounts(leader);
  } catch { /* the usual account and no review can still be chosen */ }
  if (mine !== asked) return;
  accounts.value = got;
  loading.value = false;
}, { immediate: true });
watch(() => props.canSkip, can => { if (!can && choice.value === 'none') choice.value = ''; });

const named = a => visible(`${a.email}${a.plan ? ` (${a.plan[0].toUpperCase()}${a.plan.slice(1)})` : ''}`);
const usual = computed(() => accounts.value.find(a => a.id === ''));
const others = computed(() => accounts.value.filter(a => a.id !== ''));
</script>

<template>
  <select v-model="choice" class="rounded-md border border-(--color-border-strong) bg-(--color-bg) px-2 py-1 text-(--color-text)">
    <option value="">{{ usual ? `Claude as ${named(usual)}` : `Claude on ${leaderName}` }}</option>
    <option v-for="a in others" :key="a.id" :value="a.id">Claude as {{ named(a) }}</option>
    <option v-if="loading" disabled value="loading">Looking for other accounts…</option>
    <option v-if="canSkip || showSkip" value="none" :disabled="!canSkip">No review{{ leader && !canSkip ? ' (update Fleet on the leader first)' : '' }}</option>
  </select>
</template>
