<script setup lang="ts">
import { onBeforeUnmount, onMounted, ref } from 'vue'

/**
 * Cloudflare Turnstile: the check that someone creating an account or
 * resetting a password isn't a bot. Usually invisible (it only shows when it
 * needs a click). Emits the token to send with the form, or '' when it
 * expires. With no site key (local development) it shows nothing, and the
 * server doesn't check.
 */
const props = defineProps<{ siteKey: string }>()
const emit = defineEmits<{ token: [token: string] }>()
const el = ref<HTMLElement>()
let widget: string | undefined

interface Turnstile {
  render(el: HTMLElement, opts: Record<string, unknown>): string
  reset(id: string): void
  remove(id: string): void
}
declare global {
  interface Window {
    turnstile?: Turnstile
  }
}

let loading: Promise<Turnstile> | undefined
function load(): Promise<Turnstile> {
  if (window.turnstile) return Promise.resolve(window.turnstile)
  loading ??= new Promise((resolve, reject) => {
    const s = document.createElement('script')
    s.src = 'https://challenges.cloudflare.com/turnstile/v0/api.js?render=explicit'
    s.async = true
    s.onload = () => (window.turnstile ? resolve(window.turnstile) : reject(new Error('Turnstile did not load')))
    s.onerror = () => reject(new Error('Turnstile did not load'))
    document.head.appendChild(s)
  })
  return loading
}

/** Ready for another try (a token works once). */
function reset() {
  if (widget && window.turnstile) {
    emit('token', '')
    window.turnstile.reset(widget)
  }
}
defineExpose({ reset })

onMounted(async () => {
  if (!props.siteKey) return
  const ts = await load().catch(() => undefined)
  if (!ts || !el.value) return
  widget = ts.render(el.value, {
    sitekey: props.siteKey,
    theme: 'auto',
    appearance: 'interaction-only',
    callback: (t: string) => emit('token', t),
    'expired-callback': () => emit('token', ''),
    'error-callback': () => emit('token', ''),
  })
})
onBeforeUnmount(() => {
  if (widget) window.turnstile?.remove(widget)
})
</script>

<template>
  <div v-if="siteKey" ref="el" />
</template>
