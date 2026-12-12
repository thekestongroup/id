<script setup lang="ts">
import { AtSign, Mail, User } from '@lucide/vue'
import {
  Button,
  type ButtonStatus,
  Card,
  Checkbox,
  Input,
  InputCode,
  type InputCodeProps,
  InputPassword,
  Link,
} from '@thekestongroup/ui'
import { computed, nextTick, onMounted, reactive, ref, toRef, watch } from 'vue'
import { useI18n } from 'vue-i18n'
import { RouterLink, useRoute, useRouter } from 'vue-router'
import BotCheck from '../components/BotCheck.vue'
import KestonIdPage from '../components/KestonIdPage.vue'
import PasswordRules from '../components/PasswordRules.vue'
import { api, ApiError, type ClientView, type PublicSettings } from '../lib/api'
import { follow } from '../lib/session'
import { useHandleCheck } from '../lib/handleCheck'

/**
 * Creating a personal Keston account, in three steps on one page: their
 * email address (and the bot check), the 6-digit code we email them, then
 * their name, a username and a password. Then they're signed in, and carry on to the
 * app they came from, if any.
 *
 * Organisation accounts aren't made here: their organisation creates them.
 */
const { t } = useI18n()
const route = useRoute()
const router = useRouter()
const authRequestID = computed(() => (route.query.authRequestID as string | undefined) || undefined)
const query = computed(() => (authRequestID.value ? { authRequestID: authRequestID.value } : {}))

const settings = ref<PublicSettings>()
const client = ref<ClientView>()
const loadError = ref<string>()
// The app they came from, if it takes personal accounts.
const forApp = computed(() =>
  client.value && !client.value.organisationId && client.value.accounts !== 'organisation' ? client.value.name : ''
)
onMounted(async () => {
  try {
    settings.value = await api.publicSettings()
    client.value = (await api.flow(authRequestID.value).catch(() => undefined))?.client
  } catch (e) {
    loadError.value = e instanceof Error ? e.message : String(e)
  }
})

type Step = 'email' | 'code' | 'details'
const step = ref<Step>('email')
const form = reactive({ email: '', code: '', name: '', handle: '', password: '', acceptTerms: false })
const errors = reactive<{ email?: string; name?: string; handle?: string; password?: string; acceptTerms?: string; form?: string }>({})
// Their username, checked as it's typed (it starts as one from their email).
const handleCheck = useHandleCheck(toRef(form, 'handle'), { signedIn: false, email: () => form.email })
watch(() => form.handle, () => (errors.handle = undefined))
const token = ref('')
const botCheck = ref<InstanceType<typeof BotCheck>>()
const challengeId = ref('')
const status = ref<ButtonStatus>('idle')

async function focusStep(s: Step) {
  step.value = s
  await nextTick()
  document.querySelector<HTMLElement>('main h1')?.focus()
}

function show(e: unknown) {
  if (e instanceof ApiError && e.field && e.field in errors) (errors as Record<string, string>)[e.field] = e.message
  else errors.form = e instanceof Error ? e.message : String(e)
}

function clear() {
  errors.email = errors.name = errors.handle = errors.password = errors.acceptTerms = errors.form = undefined
}

// ── 1. Email ──
async function sendCode() {
  clear()
  if (!form.email.trim()) {
    errors.email = 'Enter your email address'
    return
  }
  if (settings.value?.turnstileSiteKey && !token.value) {
    errors.form = "We're still checking you're not a robot. Wait a moment, then try again."
    return
  }
  status.value = 'loading'
  try {
    challengeId.value = (await api.signUpStart(form.email.trim(), token.value)).challengeId
    status.value = 'idle'
    form.code = ''
    await focusStep('code')
  } catch (e) {
    status.value = 'idle'
    botCheck.value?.reset()
    show(e)
  }
}

// ── 2. Code ──
const codeStatus = ref<InputCodeProps['status']>()
const codeText = ref<string>()
async function checkCode(value = form.code) {
  if (value.length < 6) {
    codeStatus.value = 'error'
    codeText.value = 'Enter all 6 digits'
    return
  }
  codeStatus.value = 'loading'
  codeText.value = 'Checking code…'
  try {
    await api.signUpVerify(challengeId.value, value)
    codeStatus.value = 'success'
    codeText.value = 'Email address confirmed'
    await focusStep('details')
  } catch (e) {
    codeStatus.value = 'error'
    codeText.value = e instanceof Error ? e.message : String(e)
    form.code = ''
    if (e instanceof ApiError && e.status === 410) restart()
  }
}

function restart() {
  challengeId.value = ''
  botCheck.value?.reset()
  focusStep('email')
}

// ── 3. Name and password ──
const rules = computed(() => settings.value?.passwordRules ?? [])
const tried = ref(false)
async function create() {
  clear()
  tried.value = true
  if (!form.name.trim()) errors.name = 'Enter your name'
  const handle = form.handle.trim().replace(/^@/, '').toLowerCase()
  if (!handle) errors.handle = t('handle.required')
  if (!form.password) errors.password = 'Choose a password'
  if (!form.acceptTerms) errors.acceptTerms = 'To create an account, agree to the terms and privacy policy'
  // A username that's still being checked, or can't be used: the field says why.
  if (errors.name || errors.handle || errors.password || errors.acceptTerms || !handleCheck.ok.value) return
  status.value = 'loading'
  try {
    const flow = await api.signUpComplete(challengeId.value, form.name.trim(), handle, form.password, form.acceptTerms, authRequestID.value)
    status.value = 'success'
    await follow(router, flow, authRequestID.value)
  } catch (e) {
    status.value = 'idle'
    if (e instanceof ApiError && e.status === 410) {
      errors.form = e.message
      restart()
      return
    }
    show(e)
  }
}
</script>

<template>
  <KestonIdPage :app="client">
    <Card v-if="loadError">
      <p class="text-sm text-red-fg" role="alert">{{ loadError }}</p>
    </Card>
    <Card v-else-if="settings && !settings.personalSignUp">
      <div class="flex flex-col gap-2">
        <h1 tabindex="-1" class="text-xl font-bold outline-none">Create a Keston account</h1>
        <p class="text-sm">You can't create a personal Keston account yet. If your organisation uses Keston, sign in with the account it gave you.</p>
      </div>
    </Card>
    <Card v-else-if="settings">
      <!-- 1. Email -->
      <form v-if="step === 'email'" class="flex flex-col gap-4" novalidate @submit.prevent="sendCode">
        <div class="flex flex-col gap-1">
          <h1 tabindex="-1" class="text-xl font-bold outline-none">Create a Keston account</h1>
          <p class="text-sm text-ink/65">
            One account for every Keston app<template v-if="forApp">, including {{ forApp }}</template>. We'll email you a code to confirm your address.
          </p>
        </div>
        <Input v-model="form.email" label="Email" type="email" autocomplete="email" :error-text="errors.email" @input="form.email = ($event.target as HTMLInputElement).value">
          <template #leading><Mail /></template>
        </Input>
        <BotCheck ref="botCheck" :site-key="settings.turnstileSiteKey" @token="token = $event" />
        <p v-if="errors.form" class="text-sm text-red-fg" role="alert">{{ errors.form }}</p>
        <Button type="submit" variant="primary" :status="status" loading-text="Sending code">Send code</Button>
        <!-- Like Sign in's "New to Keston? Create an account". -->
        <p class="text-center text-sm">
          Already have an account?
          <Link :as="RouterLink" :to="{ path: '/sign-in', query }">Sign in</Link>
        </p>
      </form>

      <!-- 2. Code -->
      <form v-else-if="step === 'code'" class="flex flex-col gap-4" @submit.prevent="checkCode()">
        <div class="flex flex-col gap-1">
          <h1 tabindex="-1" class="text-xl font-bold outline-none">Check your email</h1>
          <p class="text-sm text-ink/65">
            We've sent a 6-digit code to <span class="font-bold text-ink">{{ form.email.trim() }}</span>. It works for 15 minutes.
          </p>
        </div>
        <InputCode
          v-model="form.code"
          label="Code from the email"
          :status="codeStatus"
          :status-text="codeText"
          :disabled="codeStatus === 'loading'"
          class="items-center"
          @complete="checkCode"
        />
        <Button type="submit" variant="primary" :disabled="codeStatus === 'loading'">Continue</Button>
        <p class="text-sm text-ink/65">
          No email? Check your junk folder, or
          <Link as="button" type="button" @click="restart">use a different address</Link>.
        </p>
      </form>

      <!-- 3. Name and password -->
      <form v-else class="flex flex-col gap-4" novalidate @submit.prevent="create">
        <div class="flex flex-col gap-1">
          <h1 tabindex="-1" class="text-xl font-bold outline-none">About you</h1>
          <p class="text-sm text-ink/65">
            Your account is <span class="font-bold text-ink">{{ form.email.trim() }}</span>.
          </p>
        </div>
        <Input v-model="form.name" label="Your name" autocomplete="name" :error-text="errors.name" @input="form.name = ($event.target as HTMLInputElement).value">
          <template #leading><User /></template>
        </Input>
        <Input
          v-model="form.handle"
          :label="t('handle.label')"
          autocapitalize="off"
          autocomplete="off"
          spellcheck="false"
          :max-length="30"
          :helper="t('handle.signUpHelper')"
          :status="handleCheck.status.value"
          :status-text="handleCheck.statusText.value"
          :error-text="errors.handle"
          @input="form.handle = ($event.target as HTMLInputElement).value"
        >
          <template #leading><AtSign /></template>
        </Input>
        <InputPassword v-model="form.password" label="Password" autocomplete="new-password" :error-text="errors.password" />
        <PasswordRules v-if="rules.length" :rules="rules" :password="form.password" :invalid="tried" />
        <p class="text-sm">
          Read The Keston Group's <Link :href="settings.termsUrl" new-tab>Terms &amp; Conditions</Link> and
          <Link :href="settings.privacyUrl" new-tab>Privacy Policy</Link>.
        </p>
        <Checkbox
          v-model="form.acceptTerms"
          label="I agree to the Terms & Conditions and Privacy Policy"
          :error-text="errors.acceptTerms"
        />
        <p v-if="errors.form" class="text-sm text-red-fg" role="alert">{{ errors.form }}</p>
        <Button type="submit" variant="primary" :status="status" loading-text="Creating your account" success-text="Account created">
          Create account
        </Button>
      </form>
    </Card>

  </KestonIdPage>
</template>
