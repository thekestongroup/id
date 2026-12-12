<script setup lang="ts">
import { LogOut, UserPlus } from '@lucide/vue'
import { ActionList, type ActionListItem, Avatar, Badge, Button, Spinner } from '@thekestongroup/ui'
import { computed, onMounted, ref } from 'vue'
import { useRoute, useRouter } from 'vue-router'
import KestonIdPage from '../components/KestonIdPage.vue'
import SplitCard from '../components/SplitCard.vue'
import { api, appTakes, whyNot, type BrandingView, type ClientView, type SignedInAccount } from '../lib/api'
import { follow, signOut } from '../lib/session'

/**
 * Choose an account: every account signed in to this browser (even just
 * one), then "Use another account", and "Sign out of all accounts". During an
 * app's sign-in (?authRequestID), choosing one carries on to the app.
 *
 * The wide two-column card (SplitCard), like Sign in: the app on the left;
 * the accounts and what else you can do on the right.
 */
const route = useRoute()
const router = useRouter()
const authRequestID = computed(() => (route.query.authRequestID as string | undefined) || undefined)

const accounts = ref<SignedInAccount[]>()
const client = ref<ClientView>()
const branding = ref<BrandingView>()
const choosing = ref<string>()
const error = ref<string>()

onMounted(async () => {
  const [list, flow] = await Promise.all([api.accounts(), authRequestID.value ? api.flow(authRequestID.value) : undefined])
  if (!list.length) {
    router.replace({ path: '/sign-in', query: authRequestID.value ? { authRequestID: authRequestID.value } : {} })
    return
  }
  accounts.value = list
  client.value = flow?.client
  branding.value = flow?.branding
})

// One row per account. An account that can use more than one organisation
// (its own, ones it's a guest in, and for Keston staff the ones they
// support) goes on to Choose an organisation; with just one, straight in.
// Only what the app takes counts: an app for organisation accounts never
// offers Personal, and one for personal accounts no organisations.
const rows = computed(() => accounts.value ?? [])
const people = computed(() => rows.value.filter((r) => r.key === r.account))
const orgsOf = (account: string) => rows.value.filter((r) => r.account === account && appTakes(client.value, r))
const byKey = (key: string) => rows.value.find((a) => a.key === key)
const accountItems = computed<ActionListItem[]>(() =>
  people.value.map((account) => ({
    key: account.key,
    label: account.name,
    description: account.email,
    // None of its organisations can sign in to this app: looks disabled, and
    // says why on hover.
    disabledReason: orgsOf(account.key).length ? undefined : whyNot(client.value),
    disabled: !!choosing.value && choosing.value !== account.key,
    loading: choosing.value === account.key
  }))
)

async function choose(account: SignedInAccount) {
  const orgs = orgsOf(account.key)
  if (orgs.length > 1) {
    router.push({ path: '/choose-organisation', query: { account: account.key, ...(authRequestID.value ? { authRequestID: authRequestID.value } : {}) } })
    return
  }
  const only = orgs[0]
  if (!only) return
  choosing.value = account.key
  error.value = undefined
  try {
    await follow(router, await api.switchAccount(only, authRequestID.value), authRequestID.value)
  } catch (e) {
    error.value = e instanceof Error ? e.message : String(e)
    choosing.value = undefined
  }
}

function useAnother() {
  router.push({ path: '/sign-in', query: { add: '1', ...(authRequestID.value ? { authRequestID: authRequestID.value } : {}) } })
}
</script>

<template>
  <KestonIdPage :app="client" :branding="branding" wide>
    <div v-if="!accounts" class="flex justify-center py-12"><Spinner label="Loading" /></div>
    <SplitCard v-else :client="client" :branding="branding" title="Choose an account" intro="Signed in to this browser">
      <ActionList label="Signed-in accounts" :items="accountItems" @select="(item) => choose(byKey(item.key!)!)">
        <template #leading="{ item }">
          <Avatar :user="{ name: byKey(item.key!)!.name, avatar: byKey(item.key!)?.avatar }" size="md" decorative />
        </template>
        <template #badges="{ item }">
          <Badge v-if="orgsOf(item.key!).some((r) => r.active) && !client" size="sm" color="green">Using now</Badge>
        </template>
      </ActionList>

      <p v-if="error" class="text-sm text-red-fg" role="alert">{{ error }}</p>

      <div class="flex flex-col gap-2">
        <Button :disabled="!!choosing" @click="useAnother">
          <template #leading><UserPlus /></template>
          Use a different account
        </Button>
        <Button variant="ghost" @click="signOut(router, true)">
          <template #leading><LogOut /></template>
          Sign out of all accounts
        </Button>
      </div>
    </SplitCard>
  </KestonIdPage>
</template>
