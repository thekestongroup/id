<script setup lang="ts">
import { Avatar, Badge, Button, Card, PageHeader, Spinner, SummaryList, ThemeSwitcher, formatDateTime, useNotifications, PageSection } from '@thekestongroup/ui'
import { computed, onMounted, ref } from 'vue'
import { useRouter } from 'vue-router'
import { useI18n } from 'vue-i18n'
import { Download, Pencil } from '@lucide/vue'
import EditProfileSlideover from '../../components/EditProfileSlideover.vue'
import GuestOrganisationsCard from '../../components/GuestOrganisationsCard.vue'
import { api, ApiError, type SessionInfo } from '../../lib/api'
import { me, signOut } from '../../lib/session'

const router = useRouter()
const { t } = useI18n()
const { notify } = useNotifications()

const user = computed(() => me.value!.user)
// A personal account: no organisation of its own, so nothing restricted by one.
const personal = computed(() => !!user.value.personal)
// What the organisation lets this person change themselves.
const editable = computed(() => me.value!.editable)
// The username is always theirs to change, whatever the organisation allows.
const canEdit = computed(() => true)
const workFieldKeys = ['jobTitle', 'department', 'office', 'phone', 'mobile'] as const
const canEditWork = computed(() => workFieldKeys.some((k) => editable.value[k]))
const workDetails = computed(() => {
  const p = me.value!.profile
  const rows = workFieldKeys.map((k) => ({ label: t('workDetails.' + k), value: p.fields[k] }))
  rows.push({ label: t('workDetails.employeeId'), value: p.fields.employeeId })
  rows.push({ label: t('workDetails.manager'), value: p.manager?.name ?? '' })
  rows.push({ label: t('workDetails.startDate'), value: p.fields.startDate })
  for (const a of p.attributes)
    rows.push({ label: a.label, value: typeof a.value === 'boolean' ? t(a.value ? 'workDetails.yes' : 'workDetails.no') : String(a.value) })
  return rows.filter((r) => r.value)
})
const profileNote = computed(() =>
  personal.value
    ? undefined
    : !Object.values(editable.value).some(Boolean)
    ? 'Your organisation has restricted changing some of these.'
    : editable.value.name && editable.value.email && editable.value.picture
      ? undefined
      : 'Your organisation has restricted changing some of these.',
)
const editing = ref(false)
const details = computed(() => [
  { label: 'Name', value: user.value.name },
  { label: 'Email', value: user.value.email, description: 'You sign in with this.' },
  ...(user.value.handle ? [{ label: t('handle.label'), value: `@${user.value.handle}`, description: t('handle.description') }] : []),
  ...(personal.value ? [] : [{ label: 'Organisation', value: user.value.organisation }]),
  { label: 'Account ID', value: user.value.id, description: 'Quote this if you contact support.' },
])

// Where this account is signed in to Keston ID.
const sessions = ref<SessionInfo[]>()
const ending = ref<string>()
const exportStatus = ref<{ lastExportAt?: string; nextAvailableAt?: string; cooldownHours: number }>()
const exporting = ref(false)
onMounted(async () => {
  const [s, es] = await Promise.all([api.sessions(), api.exportStatus().catch(() => undefined)])
  sessions.value = s
  exportStatus.value = es
})

async function downloadMyData() {
  if (exporting.value) return
  exporting.value = true
  try {
    await api.downloadData()
    exportStatus.value = await api.exportStatus().catch(() => exportStatus.value)
    notify({ type: 'success', title: 'Download started', description: 'Your Keston account data has been saved as JSON.' })
  } catch (e) {
    if (e instanceof ApiError && e.code === 'cooldown') {
      exportStatus.value = await api.exportStatus().catch(() => exportStatus.value)
    }
    notify({ type: 'error', title: "Couldn't download your data", description: e instanceof Error ? e.message : String(e) })
  } finally {
    exporting.value = false
  }
}

/** A readable name for a browser, from its user agent. */
function device(ua: string) {
  const browser = /Edg\//.test(ua) ? 'Edge' : /Chrome\//.test(ua) ? 'Chrome' : /Firefox\//.test(ua) ? 'Firefox'
    : /Safari\//.test(ua) ? 'Safari' : 'A browser'
  const os = /iPhone|iPad/.test(ua) ? 'iOS' : /Android/.test(ua) ? 'Android' : /Mac OS X/.test(ua) ? 'Mac'
    : /Windows/.test(ua) ? 'Windows' : /Linux/.test(ua) ? 'Linux' : ''
  return os ? `${browser} on ${os}` : browser
}

async function end(s: SessionInfo) {
  if (s.current) return signOut(router)
  ending.value = s.id
  try {
    await api.endSession(s.id)
    sessions.value = sessions.value?.filter((x) => x.id !== s.id)
    notify({ type: 'success', title: 'Signed out', description: `${device(s.userAgent)} is no longer signed in.` })
  } finally {
    ending.value = undefined
  }
}
</script>

<template>
  <div>
    <PageSection padding="sm" width="narrow" as="div">
      <PageHeader title="Your account" description="Your Keston account signs you in to every Keston app." />
    </PageSection>

    <PageSection padding="sm" width="narrow" as="div">
      <Card title="Profile" :description="profileNote">
        <template v-if="canEdit" #actions>
          <Button size="sm" @click="editing = true">
            <template #leading><Pencil /></template>
            Edit
          </Button>
        </template>
        <div class="flex flex-col gap-4 @sm:flex-row @sm:items-start @sm:gap-6">
          <Avatar :user="user" size="xl" decorative />
          <SummaryList :items="details" class="min-w-0 flex-1" />
        </div>
      </Card>
    </PageSection>

    <PageSection v-if="workDetails.length || canEditWork" padding="sm" width="narrow" as="div">
      <Card :title="t('workDetails.title')" :description="canEditWork ? t('workDetails.restricted') : t('workDetails.intro')">
        <template v-if="canEditWork" #actions>
          <Button size="sm" @click="editing = true">
            <template #leading><Pencil /></template>
            Edit
          </Button>
        </template>
        <SummaryList :items="workDetails" />
      </Card>
    </PageSection>

    <EditProfileSlideover v-model:open="editing" />

    <PageSection padding="sm" width="narrow" as="div">
      <Card title="Appearance" description="Choose light or dark mode and a colour theme. Shared across every Keston app.">
        <ThemeSwitcher appearance="segmented" show-palettes hide-label />
      </Card>
    </PageSection>

    <PageSection padding="sm" width="narrow" as="div">
      <GuestOrganisationsCard />
    </PageSection>

    <PageSection padding="sm" width="narrow" as="div">
      <Card title="Where you're signed in" description="Sign out anywhere you don't recognise, then change your password.">
        <div v-if="!sessions" class="flex justify-center py-4"><Spinner label="Loading" /></div>
        <ul v-else class="flex flex-col divide-y divide-ink/10">
          <li v-for="s in sessions" :key="s.id" class="flex items-center gap-3 py-3 first:pt-0 last:pb-0">
            <div class="flex min-w-0 flex-1 flex-col">
              <span class="flex items-center gap-2 text-sm font-bold">
                {{ device(s.userAgent) }}
                <Badge v-if="s.current" size="sm" color="green">This device</Badge>
              </span>
              <span class="text-xs text-ink/65">
                Last used {{ formatDateTime(s.lastSeenAt) }}<template v-if="s.ip"> · {{ s.ip }}</template>
              </span>
            </div>
            <Button size="sm" :status="ending === s.id ? 'loading' : 'idle'" loading-text="Signing out" @click="end(s)">
              Sign out<span class="sr-only"> {{ device(s.userAgent) }}</span>
            </Button>
          </li>
        </ul>
      </Card>
    </PageSection>

    <PageSection padding="sm" width="narrow" as="div">
      <Card title="Your data" description="Download a copy of the information stored on your Keston account.">
        <template #actions>
          <Button
            size="sm"
            :status="exporting ? 'loading' : 'idle'"
            :disabled="!!exportStatus?.nextAvailableAt"
            loading-text="Preparing"
            @click="downloadMyData"
          >
            <template #leading><Download /></template>
            Download your data
          </Button>
        </template>
        <p v-if="exportStatus?.nextAvailableAt" class="text-sm text-ink/65">
          Last downloaded {{ formatDateTime(exportStatus.lastExportAt!) }}. You can download another copy after {{ formatDateTime(exportStatus.nextAvailableAt) }}.
        </p>
        <p v-else-if="exportStatus?.lastExportAt" class="text-sm text-ink/65">
          Last downloaded {{ formatDateTime(exportStatus.lastExportAt) }}. Available once every {{ exportStatus.cooldownHours }} hours.
        </p>
        <p v-else class="text-sm text-ink/65">
          Includes your profile details, groups, connected apps, passkeys, and recent sign-ins. Available once every 24 hours.
        </p>
      </Card>
    </PageSection>
  </div>
</template>
