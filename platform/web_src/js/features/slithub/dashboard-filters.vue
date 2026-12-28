<!-- slithub: BR-REPO-04-001: language, organisation, role and sort of the dashboard repository list. -->
<script lang="ts" setup>
import {nextTick, onBeforeUnmount, onMounted, shallowRef, useTemplateRef} from 'vue';

export type Filters = {language: string, ownerId: number, role: '' | 'owner' | 'admin' | 'write' | 'read', sort: 'stars' | 'updated' | 'name' | 'relevance'};

const props = defineProps<{filters: Filters, languages: string[], organizations: Array<{id: number, name: string}>, texts: Record<string, any>}>();
const emit = defineEmits<{change: [patch: Partial<Filters>]}>();

const roles = [['', 'textSlithubRoleAnyItem'], ['owner', 'textSlithubRoleOwner'], ['admin', 'textSlithubRoleAdmin'], ['write', 'textSlithubRoleWrite'], ['read', 'textSlithubRoleRead']] as const;
const sorts = [['stars', 'textSlithubSortStars'], ['updated', 'textSlithubSortUpdated'], ['name', 'textSlithubSortName'], ['relevance', 'textSlithubSortRelevance']] as const;
const menus = [
  {key: 'role' as const, title: 'textSlithubRole', items: roles},
  {key: 'sort' as const, title: 'textSlithubSort', items: sorts},
];

const open = shallowRef('');
const root = useTemplateRef<HTMLElement>('root');

function current(menu: typeof menus[number]) {
  const value = props.filters[menu.key];
  if (menu.key === 'role' && !value) return props.texts.textSlithubRoleAny;
  return props.texts[menu.items.find((item) => item[0] === value)![1]];
}

function button(key: string) {
  return root.value!.querySelector<HTMLButtonElement>(`[data-menu="${key}"]`)!;
}

async function toggle(key: string) {
  open.value = open.value === key ? '' : key;
  await nextTick();
  root.value!.querySelector<HTMLButtonElement>('[role="menuitem"]')?.focus();
}

function close() {
  const key = open.value;
  if (!key) return;
  open.value = '';
  button(key).focus();
}

function pick(key: 'role' | 'sort', value: string) {
  close();
  emit('change', {[key]: value} as Partial<Filters>);
}

function move(e: KeyboardEvent, step: number) {
  const items = Array.from(root.value!.querySelectorAll<HTMLButtonElement>('[role="menuitem"]'));
  if (!items.length) return;
  e.preventDefault();
  const at = items.indexOf(document.activeElement as HTMLButtonElement);
  items[(at + step + items.length) % items.length].focus();
}

function outside(e: MouseEvent) {
  if (!(e.target as Element).closest?.('.slithub-menu')) open.value = '';
}

onMounted(() => document.addEventListener('click', outside));
onBeforeUnmount(() => document.removeEventListener('click', outside));
</script>
<template>
  <div ref="root" class="slithub-filters" @keydown.esc="close">
    <select :aria-label="texts.textSlithubLanguage" :value="filters.language" @change="emit('change', {language: ($event.target as HTMLSelectElement).value})">
      <option value="">{{ texts.textSlithubAnyLanguage }}</option>
      <option v-for="language in languages" :key="language" :value="language">{{ language }}</option>
    </select>
    <select :aria-label="texts.textSlithubOrganisation" :value="filters.ownerId" @change="emit('change', {ownerId: Number(($event.target as HTMLSelectElement).value)})">
      <option :value="0">{{ texts.textSlithubAnyOrganisation }}</option>
      <option v-for="org in organizations" :key="org.id" :value="org.id">{{ org.name }}</option>
    </select>
    <div v-for="menu in menus" :key="menu.key" class="slithub-menu" @keydown.down="move($event, 1)" @keydown.up="move($event, -1)">
      <button type="button" class="ui mini basic button" aria-haspopup="menu" :aria-expanded="open === menu.key" :data-menu="menu.key" @click="toggle(menu.key)">
        {{ texts[menu.title] }}: {{ current(menu) }}
      </button>
      <div v-if="open === menu.key" role="menu">
        <button v-for="[value, label] in menu.items" :key="value" type="button" role="menuitem" @click="pick(menu.key, value)">{{ texts[label] }}</button>
      </div>
    </div>
  </div>
</template>
