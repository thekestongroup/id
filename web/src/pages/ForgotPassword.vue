<script setup lang="ts">
import { ArrowLeft, Mail } from '@lucide/vue'
import { Button, type ButtonStatus, Card, Input, InputCode, type InputCodeProps, InputPassword, Link } from '@thekestongroup/ui'
import { computed, nextTick, onMounted, reactive, ref } from 'vue'
import { RouterLink, useRoute } from 'vue-router'
import BotCheck from '../components/BotCheck.vue'
import KestonIdPage from '../components/KestonIdPage.vue'
import PasswordRules from '../components/PasswordRules.vue'
import { api, ApiError, type PublicSettings } from '../lib/api'

/**
 * Forgotten your password? Personal accounts reset it here: their email
 * address, a 6-digit code we email them, then a new password. Organisation
 * accounts are reset by their organisation's IT team (or given an access
 * pass), so an organisation's address is told to ask them.
 *
 * The page answers the same whether or not the address has an account.
 */
const route = useRoute()
const query = computed(() => route.query)

const settings = ref<PublicSettings>()
onMounted(async () => {
  settings.value = await api.publicSettings().catch(() => undefined)
})
// Without personal accounts, only the organisation advice.
const selfService = computed(() => !!settings.value?.personalSignUp)

type Step = 'email' | 'organisation' | 'code' | 'password' | 'done'
const step = ref<Step>('email')
const form = reactive({ email: '', code: '', password: '' })
const errors = reactive<{ email?: string; password?: string; form?: string }>({})
const organisation = ref('')
const token = ref('')
const botCheck = ref<InstanceType<typeof BotCheck>>()
const challengeId = ref('')
const status = ref<ButtonStatus>('idle')

async function go(s: Step) {
  step.value = s
  await nextTick()
  document.querySelector<HTMLElement>('main h1')?.focus()
}

function show(e: unknown) {
  if (e instanceof ApiError && (e.field === 'email' || e.field === 'password')) errors[e.field] = e.message
  else errors.form = e instanceof Error ? e.message : String(e)
}

async function start() {
  errors.email = errors.form = undefined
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
    const res = await api.resetStart(form.email.trim(), token.value)
    status.value = 'idle'
    if (res.organisation) {
      organisation.value = res.organisation
      await go('organisation')
      return
    }
    challengeId.value = res.challengeId ?? ''
    form.code = ''
    await go('code')
  } catch (e) {
    status.value = 'idle'
    botCheck.value?.reset()
    show(e)
  }
}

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
    await api.resetVerify(challengeId.value, value)
    codeStatus.value = 'success'
    codeText.value = 'Code accepted'
    await go('password')
  } catch (e) {
    codeStatus.value = 'error'
    codeText.value = e instanceof Error ? e.message : String(e)
    form.code = ''
    if (e instanceof ApiError && e.status === 410) restart()
  }
}

function restart() {
  challengeId.value = ''
  codeStatus.value = codeText.value = undefined
  botCheck.value?.reset()
  go('email')
}

const rules = computed(() => settings.value?.passwordRules ?? [])
const tried = ref(false)
async function save() {
  errors.password = errors.form = undefined
  tried.value = true
  if (!form.password) {
    errors.password = 'Choose a new password'
    return
  }
  status.value = 'loading'
  try {
    await api.resetComplete(challengeId.value, form.password)
    status.value = 'idle'
    await go('done')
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
  <KestonIdPage>
    <Card v-if="settings">
      <!-- Organisation accounts only (no personal accounts yet), or an
           organisation's address: its IT team resets passwords. -->
      <div v-if="!selfService || step === 'organisation'" class="flex flex-col gap-2">
        <h1 tabindex="-1" class="text-xl font-bold outline-none">Forgotten your password?</h1>
        <p class="text-sm">
          <template v-if="organisation">Your account belongs to {{ organisation }}. Ask its IT team to reset your password.</template>
          <template v-else>Ask your organisation's IT team to reset it.</template>
          They'll give you a new password to sign in with, which you can then change in your Keston account.
        </p>
        <p class="text-sm">
          If they give you an access pass instead,
          <Link :as="RouterLink" :to="{ path: '/access-pass', query }">sign in with your access pass</Link>.
        </p>
        <p v-if="organisation" class="text-sm">
          <Link as="button" type="button" @click="restart">Use a different email address</Link>
        </p>
      </div>

      <!-- 1. Email -->
      <form v-else-if="step === 'email'" class="flex flex-col gap-4" novalidate @submit.prevent="start">
        <div class="flex flex-col gap-1">
          <h1 tabindex="-1" class="text-xl font-bold outline-none">Forgotten your password?</h1>
          <p class="text-sm text-ink/65">Enter your account's email address and we'll send you a code to choose a new password.</p>
        </div>
        <Input v-model="form.email" label="Email" type="email" autocomplete="username" :error-text="errors.email">
          <template #leading><Mail /></template>
        </Input>
        <BotCheck ref="botCheck" :site-key="settings.turnstileSiteKey" @token="token = $event" />
        <p v-if="errors.form" class="text-sm text-red-fg" role="alert">{{ errors.form }}</p>
        <Button type="submit" variant="primary" :status="status" loading-text="Sending code">Send code</Button>
        <p class="text-sm text-ink/65">
          Got an access pass from your IT team?
          <Link :as="RouterLink" :to="{ path: '/access-pass', query }">Sign in with your access pass</Link>
        </p>
      </form>

      <!-- 2. Code -->
      <form v-else-if="step === 'code'" class="flex flex-col gap-4" @submit.prevent="checkCode()">
        <div class="flex flex-col gap-1">
          <h1 tabindex="-1" class="text-xl font-bold outline-none">Check your email</h1>
          <p class="text-sm text-ink/65">
            If <span class="font-bold text-ink">{{ form.email.trim() }}</span> has a Keston account, we've sent it a
            6-digit code. It works for 15 minutes.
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
          <Link as="button" type="button" @click="restart">try a different address</Link>.
        </p>
      </form>

      <!-- 3. New password -->
      <form v-else-if="step === 'password'" class="flex flex-col gap-4" novalidate @submit.prevent="save">
        <div class="flex flex-col gap-1">
          <h1 tabindex="-1" class="text-xl font-bold outline-none">Choose a new password</h1>
          <p class="text-sm text-ink/65">You'll be signed out everywhere, then you can sign in with it.</p>
        </div>
        <InputPassword v-model="form.password" label="New password" autocomplete="new-password" :error-text="errors.password" />
        <PasswordRules v-if="rules.length" :rules="rules" :password="form.password" :invalid="tried" />
        <p v-if="errors.form" class="text-sm text-red-fg" role="alert">{{ errors.form }}</p>
        <Button type="submit" variant="primary" :status="status" loading-text="Saving">Save password</Button>
      </form>

      <!-- Done -->
      <div v-else class="flex flex-col gap-2">
        <h1 tabindex="-1" class="text-xl font-bold outline-none">Password changed</h1>
        <p class="text-sm">Sign in with your new password.</p>
      </div>
    </Card>
    <p class="text-center text-sm">
      <Link :as="RouterLink" :to="{ path: '/sign-in', query }" class="inline-flex items-center gap-1">
        <ArrowLeft class="size-4" aria-hidden="true" />
        Back to sign in
      </Link>
    </p>
  </KestonIdPage>
</template>
