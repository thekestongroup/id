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
 * `email`: their email address (a username can't be it).
 * `ok` is false while checking or when it can't be used.
 */
export function useHandleCheck(
  value: Ref<string>,
  opts: { signedIn: boolean; current?: () => string | undefined; email?: () => string | undefined },
) {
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
    const email = opts.email?.()
    const local = !/^[a-z0-9_]{3,30}$/.test(handle) ? t('handle.format') : email && handleIsEmail(handle, email) ? t('handle.email') : undefined
    if (local) {
      status.value = 'error'
      statusText.value = local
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
        statusText.value = check.available ? t('handle.available') : check.reason === 'taken' ? t('handle.taken') : check.reason === 'email' ? t('handle.email') : check.message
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

/**
 * The username is the part of the email before the @, give or take dots,
 * underscores and a number on the end (as Keston ID's profile.HandleIsEmail).
 * Usernames are shown to everyone, so they mustn't give the address away.
 */
export function handleIsEmail(handle: string, email: string): boolean {
  const alnum = (s: string) => s.toLowerCase().replace(/[^a-z0-9]/g, '')
  const local = alnum(email.split('@')[0] ?? '')
  const stem = (s: string) => s.replace(/[0-9]+$/, '')
  return local.length >= 3 && stem(alnum(handle)) === stem(local)
}
