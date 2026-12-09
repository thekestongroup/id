import { ref, watch, type Ref } from 'vue'
import type { InputProps } from '@thekestongroup/ui'
import { api } from './api'
import { i18n } from '../i18n'

/**
 * Checking a username as it's typed, like Keston UI's "Username availability"
 * example: "Checking username…" straight away, then, once typing pauses (so
 * it isn't one request per letter), "Username available" or why not.
 *
 * `current`: their username now (it's free for them, so nothing to say).
 * `ok` is false while checking or when it can't be used.
 */
export function useHandleCheck(value: Ref<string>, opts: { signedIn: boolean; current?: () => string | undefined }) {
  const t = i18n.global.t
  const status = ref<InputProps['status']>()
  const statusText = ref<string>()
  const ok = ref(true)
  let timer: ReturnType<typeof setTimeout> | undefined
  let latest = 0

  watch(value, (raw) => {
    clearTimeout(timer)
    const id = ++latest
    const handle = raw.trim().replace(/^@/, '').toLowerCase()
    if (!handle || handle === opts.current?.()) {
      status.value = statusText.value = undefined
      ok.value = !!handle
      return
    }
    // Not worth asking the server about: say why now.
    if (!/^[a-z0-9_]{3,30}$/.test(handle)) {
      status.value = 'error'
      statusText.value = t('handle.format')
      ok.value = false
      return
    }
    status.value = 'loading'
    statusText.value = t('handle.checking')
    ok.value = false
    timer = setTimeout(async () => {
      try {
        const check = await api.handleAvailable(handle, opts.signedIn)
        if (id !== latest) return // they've typed something else since
        ok.value = check.available
        status.value = check.available ? 'success' : 'error'
        statusText.value = check.available ? t('handle.available') : check.reason === 'taken' ? t('handle.taken') : check.message
      } catch {
        if (id !== latest) return
        // Couldn't check: let them try; saving checks again.
        ok.value = true
        status.value = statusText.value = undefined
      }
    }, 400)
  })

  return { status, statusText, ok }
}

/** A username to suggest from an email address: the part before the @, tidied up. */
export function suggestHandle(email: string): string {
  const base = email.split('@')[0].toLowerCase().replace(/[^a-z0-9_]/g, '').slice(0, 30)
  return base.length >= 3 ? base : ''
}
