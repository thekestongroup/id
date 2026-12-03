<script setup lang="ts">
import { LogOut, UserPlus } from '@lucide/vue'
import { ActionList, type ActionListItem, Avatar, Badge, Button, Divider, Spinner } from '@thekestongroup/ui'
import { computed, onMounted, ref } from 'vue'
import { useRoute, useRouter } from 'vue-router'
import KestonIdPage from '../components/KestonIdPage.vue'
import SplitCard from '../components/SplitCard.vue'
import { api, type ClientView, type SignedInAccount } from '../lib/api'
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
})

// One row per account. Half-signed-in accounts say so at the top right.
const byId = (id: string) => accounts.value?.find((a) => a.id === id)
const accountItems = computed<ActionListItem[]>(() =>
  (accounts.value ?? []).map((account) => ({
    key: account.id,
    label: account.name,
    description: account.email,
    note: account.needsMfa ? 'Needs a code' : undefined,
    disabled: !!choosing.value && choosing.value !== account.id,
    loading: choosing.value === account.id
  }))
)

async function choose(account: SignedInAccount) {
  choosing.value = account.id
  error.value = undefined
  try {
    await follow(router, await api.switchAccount(account.id, authRequestID.value), authRequestID.value)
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
  <KestonIdPage :app="client" wide>
    <div v-if="!accounts" class="flex justify-center py-12"><Spinner label="Loading" /></div>
    <SplitCard v-else :client="client" title="Choose an account" intro="Signed in to this browser">
      <ActionList label="Signed-in accounts" :items="accountItems" @select="(item) => choose(byId(item.key!)!)">
        <template #leading="{ item }">
          <Avatar :user="{ name: item.label, avatar: byId(item.key!)?.avatar }" size="md" decorative />
        </template>
        <template #badges="{ item }">
          <Badge v-if="byId(item.key!)?.active && !client" size="sm" color="green">Using now</Badge>
        </template>
      </ActionList>

      <p v-if="error" class="text-sm text-red-fg" role="alert">{{ error }}</p>

      <div class="flex flex-col gap-2">
        <Button :disabled="!!choosing" @click="useAnother">
          <template #leading><UserPlus /></template>
          Use a different account
        </Button>
        <Divider />
        <Button variant="ghost" @click="signOut(router, true)">
          <template #leading><LogOut /></template>
          Sign out of all accounts
        </Button>
      </div>
    </SplitCard>
  </KestonIdPage>
</template>
