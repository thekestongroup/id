<script setup lang="ts">
import { Copy } from '@lucide/vue'
import { Button, type ButtonStatus, InputPassword, Slideover, useNotifications } from '@thekestongroup/ui'
import { ref, watch } from 'vue'
import { api, ApiError } from '../lib/api'
import { loadMe } from '../lib/session'

/** Regenerating 10 new MFA backup codes (replaces any earlier unused ones). */
const open = defineModel<boolean>('open', { default: false })
const { notify } = useNotifications()

const password = ref('')
const needsPassword = ref(false)
const passwordError = ref<string>()
const status = ref<ButtonStatus>('idle')
const codes = ref<string[]>()

watch(open, (isOpen) => {
  if (!isOpen) return
  password.value = ''
  needsPassword.value = false
  passwordError.value = undefined
  status.value = 'idle'
  codes.value = undefined
})

async function generate() {
  passwordError.value = undefined
  if (needsPassword.value && !password.value) {
    passwordError.value = 'Enter your password'
    return
  }
  status.value = 'loading'
  try {
    const res = await api.regenerateBackupCodes(needsPassword.value ? password.value : undefined)
    codes.value = res.backupCodes
    await loadMe(true)
  } catch (e) {
    if (e instanceof ApiError && e.code === 'reauthenticate') {
      needsPassword.value = true
      passwordError.value = e.message
    } else if (e instanceof ApiError && e.field === 'password') {
      passwordError.value = e.message
    } else {
      notify({ type: 'error', title: "Couldn't create backup codes", description: e instanceof Error ? e.message : String(e) })
    }
  } finally {
    status.value = 'idle'
  }
}

async function copyAll() {
  if (!codes.value?.length) return
  await navigator.clipboard.writeText(codes.value.join('\n'))
  notify({ type: 'success', title: 'Backup codes copied' })
}
</script>

<template>
  <Slideover
    v-model:open="open"
    title="New backup codes"
    :description="codes ? 'Save these somewhere safe, like a password manager. You won\'t see them again.' : 'Create 10 new one-time codes. Any earlier unused backup codes will stop working.'"
    initial-focus="auto"
  >
    <template #body>
      <div v-if="codes" class="flex flex-col gap-4">
        <ul class="grid grid-cols-2 gap-2 rounded bg-surface-muted p-4 text-center font-mono text-sm select-all">
          <li v-for="c in codes" :key="c">{{ c }}</li>
        </ul>
      </div>
      <form v-else class="flex flex-col gap-4" novalidate @submit.prevent="generate">
        <p class="text-sm text-ink/75">
          Use backup codes if you lose access to your authenticator app. Generating a new set replaces all previous unused codes immediately.
        </p>
        <InputPassword
          v-if="needsPassword"
          v-model="password"
          label="Your password"
          helper="You signed in a while ago, so confirm it's you."
          autocomplete="current-password"
          :error-text="passwordError"
        />
        <button type="submit" class="hidden" tabindex="-1" aria-hidden="true" />
      </form>
    </template>
    <template #footer="{ close }">
      <template v-if="codes">
        <Button @click="copyAll">
          <template #leading><Copy /></template>
          Copy codes
        </Button>
        <Button variant="primary" @click="close">Done</Button>
      </template>
      <template v-else>
        <Button :disabled="status !== 'idle'" @click="close">Cancel</Button>
        <Button variant="primary" :status="status" loading-text="Creating" @click="generate">Create new codes</Button>
      </template>
    </template>
  </Slideover>
</template>
