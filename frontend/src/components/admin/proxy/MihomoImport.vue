<template>
  <section class="space-y-4" aria-labelledby="mihomo-import-label">
    <div>
      <label id="mihomo-import-label" class="input-label" for="mihomo-source">
        {{ t('admin.proxies.mihomo.source') }}
      </label>
      <textarea
        id="mihomo-source"
        v-model="source"
        :disabled="disabled || submitting"
        class="input min-h-24 resize-y font-mono text-sm"
        rows="4"
        autocomplete="off"
        autocapitalize="off"
        :spellcheck="false"
        aria-describedby="mihomo-source-hint"
        :placeholder="t('admin.proxies.mihomo.sourcePlaceholder')"
      />
      <p id="mihomo-source-hint" class="input-hint mt-1.5">{{ t('admin.proxies.mihomo.sourceHint') }}</p>
    </div>

    <div class="flex flex-wrap items-center justify-between gap-2">
      <button
        type="button"
        class="btn btn-secondary btn-sm"
        :disabled="disabled || submitting || busy || !source.trim()"
        @click="preview"
      >
        <Icon v-if="busy" name="refresh" size="sm" class="mr-2 animate-spin" />
        {{ t(busy ? 'admin.proxies.mihomo.parsing' : 'admin.proxies.mihomo.preview') }}
      </button>
      <div v-if="result" class="flex flex-wrap items-center gap-2 text-xs text-gray-500 dark:text-gray-400" role="status">
        <span>{{ t('admin.proxies.parsedCount', { count: result.proxies.length }) }}</span>
        <span v-if="result.duplicate">{{ t('admin.proxies.duplicateCount', { count: result.duplicate }) }}</span>
        <span v-if="result.invalid" class="text-amber-700 dark:text-amber-400">
          {{ t('admin.proxies.invalidCount', { count: result.invalid }) }}
        </span>
      </div>
    </div>
    <p v-if="error" class="text-sm text-red-600 dark:text-red-400" role="alert">{{ error }}</p>

    <div v-if="result?.proxies.length" class="overflow-hidden rounded-lg border border-gray-200 dark:border-dark-600">
      <label class="flex items-center gap-2 bg-gray-50 px-3 py-2 text-sm dark:bg-dark-700">
        <input
          type="checkbox"
          class="rounded border-gray-300 text-primary-600"
          :disabled="submitting"
          :checked="selected.size === result.proxies.length"
          :indeterminate="selected.size > 0 && selected.size < result.proxies.length"
          @change="selectAll(($event.target as HTMLInputElement).checked)"
        />
        {{ t('common.selectAll') }}
        <span class="ml-auto text-xs text-gray-500 dark:text-gray-400">
          {{ t('admin.proxies.mihomo.selected', { count: selected.size, total: result.proxies.length }) }}
        </span>
      </label>
      <div class="max-h-60 divide-y divide-gray-100 overflow-y-auto dark:divide-dark-600">
        <label
          v-for="(row, index) in result.proxies"
          :key="index"
          class="flex cursor-pointer items-center gap-3 px-3 py-2 hover:bg-gray-50 dark:hover:bg-dark-700"
          data-test="node-row"
        >
          <input
            v-model="selected"
            :value="index"
            :disabled="submitting"
            type="checkbox"
            class="rounded border-gray-300 text-primary-600"
          />
          <span class="min-w-0 flex-1">
            <span class="block truncate text-sm font-medium text-gray-900 dark:text-white">{{ row.name }}</span>
            <span class="block truncate font-mono text-xs text-gray-500 dark:text-gray-400">{{ addressOf(row) }}</span>
          </span>
          <span class="badge badge-primary shrink-0">{{ row.protocol.toUpperCase() }}</span>
        </label>
      </div>
    </div>
  </section>
</template>

<script setup lang="ts">
import { onUnmounted, ref, shallowRef, watch } from 'vue'
import { useI18n } from 'vue-i18n'
import { adminAPI } from '@/api/admin'
import Icon from '@/components/icons/Icon.vue'
import type { MihomoPreview, MihomoNode } from '@/types'
import { addressOf, nodeName } from './mihomo'

defineProps<{ disabled: boolean; submitting: boolean }>()
const emit = defineEmits<{ select: [nodes: MihomoNode[]] }>()
const { t } = useI18n()
const source = ref('')
const error = ref('')
const busy = ref(false)
const result = shallowRef<MihomoPreview | null>(null)
const selected = ref(new Set<number>())
let controller: AbortController | undefined

function selectAll(checked: boolean) {
  selected.value = new Set(checked ? result.value?.proxies.map((_, i) => i) : [])
}

watch(selected, (indices) => {
  emit('select', result.value?.proxies.filter((_, idx) => indices.has(idx)) ?? [])
})

watch(source, () => {
  controller?.abort()
  result.value = null
  selectAll(false)
  busy.value = false
  error.value = ''
}, { flush: 'sync' })

async function preview() {
  const request = new AbortController()
  controller = request
  busy.value = true
  error.value = ''
  result.value = null
  selectAll(false)
  try {
    const data = await adminAPI.proxies.previewMihomo(source.value.trim(), request.signal)
    if (request.signal.aborted) return
    result.value = { ...data, proxies: data.proxies.map(row => ({ ...row, name: nodeName(row) })) }
    selectAll(true)
    if (!data.proxies.length) error.value = t('admin.proxies.mihomo.empty')
  } catch {
    if (!request.signal.aborted) error.value = t('admin.proxies.mihomo.previewFailed')
  } finally {
    if (request === controller) busy.value = false
  }
}

onUnmounted(() => controller?.abort())
</script>

<style scoped>
textarea {
  -webkit-text-security: disc;
}
textarea::placeholder {
  -webkit-text-security: none;
}
</style>
