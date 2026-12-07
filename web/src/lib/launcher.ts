import type { AppLauncherApp } from '@thekestongroup/ui'
import { ref } from 'vue'
import { api, type Me } from './api'

/**
 * The header's app launcher: only the apps this account can use (Keston ID
 * decides: GET /v1/me/launcher), and a login hint that keeps both the account
 * and the organisation it's using when moving to another app.
 */
export const launcherApps = ref<AppLauncherApp[]>()

export async function loadLauncher() {
  try {
    const list = await api.launcher()
    launcherApps.value = list.map((a) => ({
      id: a.id,
      label: a.label,
      href: a.href,
      icon: a.icon ?? (a.logoUrl ? { light: a.logoUrl } : undefined),
      signsIn: a.signsIn,
    }))
  } catch {
    // Keep the launcher to Keston ID rather than list apps they may not have.
    launcherApps.value = undefined
  }
}

/** "email", or "email|organisation" when the account is using an organisation it's a guest in. */
export function loginHintFor(me: Me): string {
  const org = me.activeOrganisation
  return org?.kind === 'guest' ? `${me.user.email}|${org.id}` : me.user.email
}

/** Splits a login hint into the email and the organisation, if it names one. */
export function parseLoginHint(hint: string): { email: string; organisationId?: string } {
  const i = hint.lastIndexOf('|')
  const id = i >= 0 ? hint.slice(i + 1).trim() : ''
  if (/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(id))
    return { email: hint.slice(0, i).trim(), organisationId: id.toLowerCase() }
  return { email: hint.trim() }
}
