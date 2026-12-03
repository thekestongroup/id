<script setup lang="ts">
import { BadgeCheck, LogOut, UserPlus } from '@lucide/vue'
import { ActionList, type ActionListItem, Avatar, Badge, Button, Card, Divider, Link, Spinner } from '@thekestongroup/ui'
import { computed, onMounted, ref } from 'vue'
import { useRoute, useRouter } from 'vue-router'
import BrandMark from '../components/BrandMark.vue'
import KestonIdPage from '../components/KestonIdPage.vue'
import { api, type ClientView, type SignedInAccount } from '../lib/api'
import { follow, signOut } from '../lib/session'

/**
 * Choose an account: every account signed in to this browser (even just
 * one), then "Use another account", and "Sign out of all accounts". During an
 * app's sign-in (?authRequestID), choosing one carries on to the app.
 *
 * A wide card in two columns: the app's logo, "Choose an account" and "to
 * continue to <app>" on the left; the accounts and what else you can do on
 * the right (one column on narrow screens). "Sign in with Keston ID" and the
 * app's privacy and terms links are in the card's footer.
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
    <Card v-else padding="none">
      <!-- Generous padding: 24px on phones, 40px from tablet up. -->
      <div class="grid gap-8 p-6 sm:p-10 md:grid-cols-[2fr_3fr] md:gap-12">
        <!-- Left: the app, and what this page is for. -->
        <div class="flex flex-col items-start gap-5">
          <template v-if="client">
            <img
              v-if="client.logoUrl"
              :src="client.logoUrl"
              alt=""
              referrerpolicy="no-referrer"
              class="h-14 max-w-full object-contain"
            />
            <Avatar v-else :user="{ name: client.name }" size="lg" decorative />
          </template>
          <BrandMark v-else brand="id" class="size-14" />
          <div class="flex flex-col gap-1.5">
            <h1 tabindex="-1" class="text-2xl font-bold outline-none">Choose an account</h1>
            <p v-if="client" class="text-base">
              to continue to <span class="font-bold">{{ client.name }}</span>
            </p>
            <p v-else class="text-base">Signed in to this browser</p>
            <p v-if="client && client.verification !== 'none'" class="mt-1 flex items-center gap-1 text-sm text-ink/65">
              <BadgeCheck class="size-4 shrink-0 text-primary-fg" aria-hidden="true" />
              Verified by The Keston Group
            </p>
          </div>
        </div>

        <!-- Right: the accounts, then another account or signing out. -->
        <div class="flex flex-col gap-4">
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
        </div>
      </div>

      <!-- Who's signing you in, and the app's small print: the same side
           padding as the content, so the edges line up. -->
      <div class="flex flex-col gap-2 border-t border-ink/10 px-6 py-4 text-sm text-ink/65 sm:flex-row sm:items-center sm:justify-between sm:px-10">
          <span class="flex items-center gap-2">
            <BrandMark brand="id" class="size-5" />
            Sign in with Keston ID
          </span>
          <!-- Each link says whose page it is, even read on its own (e.g. in a
               screen reader's list of links). The dot is only decoration. -->
          <span v-if="client && (client.privacyUrl || client.termsUrl)">
            <template v-if="client.privacyUrl"><Link :href="client.privacyUrl" new-tab>{{ client.name }}'s privacy policy</Link></template>
            <span v-if="client.privacyUrl && client.termsUrl" aria-hidden="true"> · </span>
            <template v-if="client.termsUrl">
              <Link :href="client.termsUrl" new-tab><span :class="client.privacyUrl && 'sr-only'">{{ client.name }}'s </span>terms</Link>
            </template>
          </span>
      </div>
    </Card>
  </KestonIdPage>
</template>
