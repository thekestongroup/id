<script setup lang="ts">
import { ArrowLeft, KeyRound, Lock, Mail } from '@lucide/vue'
import { Button, type ButtonStatus, Divider, Input, InputPassword, Link } from '@thekestongroup/ui'
import { computed, onBeforeUnmount, onMounted, reactive, ref, watch } from 'vue'
import { RouterLink } from 'vue-router'
import FlowState from '../components/FlowState.vue'
import KestonIdPage from '../components/KestonIdPage.vue'
import SplitCard from '../components/SplitCard.vue'
import { api, ApiError, type BrandingView } from '../lib/api'
import { autofillSupported, cancelled, passkeyError, passkeySignIn, passkeysSupported } from '../lib/passkeys'
import { useFlow } from '../lib/useFlow'

/**
 * Signing in: the wide two-column card (SplitCard), like Choose an account.
 * The app's logo, "Sign in" and "to continue to <app>" on the left (without
 * an app, signing in to Keston ID itself, the Keston ID mark); email and
 * password and passkeys on the right.
 *
 * Access passes are reached from Forgot password?, as an admin gives one
 * when someone's locked out. The terms and privacy policy are agreed to on
 * their own page (RequiredActions), the first time and when they change.
 */
const { authRequestID, flow, client, error: flowError, refused, loading, next } = useFlow('sign-in')

const form = reactive({ email: '', password: '' })
// The email the app suggested (e.g. the account you were using in the Keston
// app you came from), unless they've started typing one.
watch(
  () => flow.value?.loginHint,
  (hint) => {
    if (hint && !form.email) form.email = hint
  }
)
const errors = reactive<{ email?: string; password?: string; form?: string }>({})
const status = ref<ButtonStatus>('idle')

async function signIn() {
  errors.email = form.email.trim() ? undefined : 'Enter your email address'
  errors.password = form.password ? undefined : 'Enter your password'
  errors.form = undefined
  if (errors.email || errors.password) return
  status.value = 'loading'
  try {
    const flow = await api.signIn(form.email.trim(), form.password, authRequestID.value)
    status.value = 'success'
    await next(flow)
  } catch (e) {
    status.value = 'idle'
    // Signed in, but the app is off for them: the page offers "Request access".
    if (e instanceof ApiError && e.code === 'app_refused') return window.location.reload()
    if (e instanceof ApiError && (e.field === 'email' || e.field === 'password')) errors[e.field] = e.message
    else errors.form = e instanceof Error ? e.message : String(e)
  }
}

// Passkeys: offered in the email field's autofill where the browser can,
// and with a button (which also finds security keys and phones nearby).
const canUsePasskeys = passkeysSupported()
const passkeyStatus = ref<ButtonStatus>('idle')
let autofill: AbortController | undefined

async function waitForAutofill() {
  if (!(await autofillSupported())) return
  autofill = new AbortController()
  try {
    const flow = await passkeySignIn(authRequestID.value, autofill.signal)
    passkeyStatus.value = 'success'
    await next(flow)
  } catch (e) {
    if (!cancelled(e)) errors.form = passkeyError(e)
  }
}

async function signInWithPasskey() {
  // Only one passkey request at a time: the button's replaces autofill's.
  autofill?.abort()
  errors.form = undefined
  passkeyStatus.value = 'loading'
  try {
    const flow = await passkeySignIn(authRequestID.value)
    passkeyStatus.value = 'success'
    await next(flow)
  } catch (e) {
    passkeyStatus.value = 'idle'
    if (!cancelled(e)) errors.form = passkeyError(e)
    waitForAutofill()
  }
}

onMounted(waitForAutofill)
onBeforeUnmount(() => autofill?.abort())

// Accounts already signed in to this browser (e.g. they came here with "Use
// a different account"): a link back to choosing one of them.
const signedInCount = ref(0)
// Anyone can create a personal account, unless this app only takes
// organisation accounts (e.g. Keston Admin).
const canSignUp = ref(false)
onMounted(async () => {
  const settings = await api.publicSettings().catch(() => undefined)
  canSignUp.value = !!settings?.personalSignUp
})
const offerSignUp = computed(
  () => canSignUp.value && !client.value?.organisationId && client.value?.accounts !== 'organisation'
)

onMounted(async () => {
  signedInCount.value = new Set((await api.accounts().catch(() => [])).filter((a) => a.id).map((a) => a.id)).size
})

const domainBranding = ref<BrandingView>()
let brandTimer: ReturnType<typeof setTimeout> | undefined
watch(
  () => form.email,
  (email) => {
    clearTimeout(brandTimer)
    const at = email.trim().indexOf('@')
    const domain = at >= 0 ? email.trim().slice(at + 1).toLowerCase() : ''
    if (!domain.includes('.')) {
      domainBranding.value = undefined
      return
    }
    brandTimer = setTimeout(async () => {
      const b = await api.branding(domain, client.value?.id).catch(() => undefined)
      domainBranding.value = b && (b.logoUrl || b.accentColor || b.backgroundColor || b.signInTitle || b.signInSubtitle || b.supportUrl) ? b : undefined
    }, 250)
  },
)
onBeforeUnmount(() => clearTimeout(brandTimer))
const activeBranding = computed(() => domainBranding.value ?? flow.value?.branding)
</script>

<template>
  <!-- Wide like Choose an account; a narrow card if it can't go on. -->
  <KestonIdPage :app="client" :branding="activeBranding" :wide="!flowError">
    <FlowState :loading="loading" :error="flowError" :refused="refused">
      <!-- Back to the signed-in accounts: above the card, like a back link
           (on phones, at the top of the page, in line with the content). -->
      <div class="flex flex-col gap-4 max-sm:gap-0">
        <p v-if="signedInCount" class="text-sm max-sm:px-6 max-sm:pt-6">
          <Link
            :as="RouterLink"
            :to="{ path: '/choose-account', query: authRequestID ? { authRequestID } : {} }"
            class="inline-flex items-center gap-1"
          >
            <ArrowLeft class="size-4" aria-hidden="true" />
            Use a signed-in account
          </Link>
        </p>
        <SplitCard :client="client" :branding="activeBranding" title="Sign in" intro="with your Keston account">
          <form class="flex flex-col gap-4" novalidate @submit.prevent="signIn">
            <Input v-model="form.email" label="Email" type="email" autocomplete="username webauthn" :error-text="errors.email" @input="form.email = ($event.target as HTMLInputElement).value">
              <template #leading><Mail /></template>
            </Input>
            <!-- Forgot password? shows by the label but is reached by Tab after
                 the field, so people typing their password aren't sent to it. -->
            <InputPassword
              v-model="form.password"
              label="Password"
              autocomplete="current-password"
              :error-text="errors.password"
            >
              <template #leading><Lock /></template>
              <template #label-trailing>
                <Link :as="RouterLink" :to="{ path: '/forgot-password', query: $route.query }" class="text-ink/65">Forgot password?</Link>
              </template>
            </InputPassword>
            <p v-if="errors.form" class="text-sm text-red-fg" role="alert">{{ errors.form }}</p>
            <Button type="submit" variant="primary" :status="status" loading-text="Signing in" success-text="Signed in">
              Sign in
            </Button>
          </form>

          <template v-if="canUsePasskeys">
            <Divider label="or" />
            <Button
              :status="passkeyStatus"
              loading-text="Waiting for your passkey"
              success-text="Signed in"
              @click="signInWithPasskey"
            >
              <template #leading><KeyRound /></template>
              Sign in with a passkey
            </Button>
          </template>

          <p v-if="offerSignUp" class="text-center text-sm">
            New to Keston?
            <Link :as="RouterLink" :to="{ path: '/sign-up', query: authRequestID ? { authRequestID } : {} }">Create an account</Link>
          </p>
        </SplitCard>
      </div>
    </FlowState>
  </KestonIdPage>
</template>
