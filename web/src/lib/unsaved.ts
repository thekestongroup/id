import { computed, nextTick, ref, toValue, watch, type MaybeRefOrGetter } from 'vue'

/**
 * Whether a Slideover's form has changed since it opened, for its
 * `unsaved-changes` prop: closing it (×, Escape, outside, Cancel) then asks
 * "Discard changes?" first. The form is noted just after it opens, once it
 * has been filled in or cleared.
 */
export function useUnsaved(open: MaybeRefOrGetter<boolean>, form: () => unknown) {
  const start = ref<string>()
  watch(
    () => toValue(open),
    (isOpen) => {
      start.value = undefined
      if (isOpen) void nextTick(() => (start.value = JSON.stringify(form())))
    },
    { immediate: true },
  )
  return computed(() => start.value !== undefined && JSON.stringify(form()) !== start.value)
}
