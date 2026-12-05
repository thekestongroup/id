<script setup lang="ts">
import { ArrowLeft, Building2, LifeBuoy, UserRound, Users } from '@lucide/vue'
import { ActionList, type ActionListItem, Badge, Link, Spinner } from '@thekestongroup/ui'
import { computed, onMounted, ref } from 'vue'
import { RouterLink, useRoute, useRouter } from 'vue-router'
import KestonIdPage from '../components/KestonIdPage.vue'
import SplitCard from '../components/SplitCard.vue'
import { api, appTakes, type ClientView, type SignedInAccount } from '../lib/api'
import { follow } from '../lib/session'

/**
 * Choose an organisation: the second step of choosing an account, for an
 * account that can use more than one. Its own organisation (or Personal, for
 * a personal account), the ones it's a guest in (Guest), and for Keston staff
 * the ones they support (Support). Back goes to Choose an account.
 */
const route = useRoute()
const router = useRouter()
const authRequestID = computed(() => (route.query.authRequestID as string | undefined) || undefined)
const accountKey = computed(() => route.query.account as string | undefined)
const back = computed(() => ({ path: '/choose-account', query: authRequestID.value ? { authRequestID: authRequestID.value } : {} }))

const rows = ref<SignedInAccount[]>()
const client = ref<ClientView>()
const choosing = ref<string>()
const error = ref<string>()

onMounted(async () => {
  const [list, flow] = await Promise.all([api.accounts(), authRequestID.value ? api.flow(authRequestID.value) : undefined])
  // Only the organisations the app takes (e.g. not Personal in an app for
  // organisation accounts).
  const mine = list.filter((r) => r.account === accountKey.value && appTakes(flow?.client, r))
  // Signed out since, or nothing to choose between: back to the accounts.
  if (mine.length < 2) {
    router.replace(back.value)
    return
  }
  rows.value = mine
  account.value = list.find((r) => r.key === accountKey.value)
  client.value = flow?.client
})

const account = ref<SignedInAccount>()
const suffix = { home: '', guest: ' (Guest)', support: ' (Support)' }
const icon = (r: SignedInAccount) => (r.kind === 'support' ? LifeBuoy : r.kind === 'guest' ? Users : r.organisation ? Building2 : UserRound)
const byKey = (key: string) => rows.value?.find((r) => r.key === key)
const items = computed<ActionListItem[]>(() =>
  (rows.value ?? []).map((r) => ({
    key: r.key,
    label: (r.organisation || 'Personal') + suffix[r.kind],
    disabled: !!choosing.value && choosing.value !== r.key,
    loading: choosing.value === r.key,
  })),
)

async function choose(row: SignedInAccount) {
  choosing.value = row.key
  error.value = undefined
  try {
    await follow(router, await api.switchAccount(row, authRequestID.value), authRequestID.value)
  } catch (e) {
    error.value = e instanceof Error ? e.message : String(e)
    choosing.value = undefined
  }
}
</script>

<template>
  <KestonIdPage :app="client" wide>
    <div v-if="!rows" class="flex justify-center py-12"><Spinner label="Loading" /></div>
    <div v-else class="flex flex-col gap-4 max-sm:gap-0">
      <!-- Back to the accounts: above the card, like Sign in's back link. -->
      <p class="text-sm max-sm:px-6 max-sm:pt-6">
        <Link :as="RouterLink" :to="back" class="inline-flex items-center gap-1">
          <ArrowLeft class="size-4" aria-hidden="true" />
          Back
        </Link>
      </p>
      <SplitCard :client="client" title="Choose an organisation" :intro="account?.email">
        <ActionList label="Organisations" :items="items" @select="(item) => choose(byKey(item.key!)!)">
          <template #leading="{ item }">
            <span class="flex size-10 items-center justify-center rounded-full bg-surface-muted">
              <component :is="icon(byKey(item.key!)!)" class="size-5" aria-hidden="true" />
            </span>
          </template>
          <template #badges="{ item }">
            <Badge v-if="byKey(item.key!)?.active && !client" size="sm" color="green">Using now</Badge>
          </template>
        </ActionList>
        <p v-if="error" class="text-sm text-red-fg" role="alert">{{ error }}</p>
      </SplitCard>
    </div>
  </KestonIdPage>
</template>
