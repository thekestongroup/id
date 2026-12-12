<script setup lang="ts">
import { Button, type ButtonStatus, Input, InputPassword, Slideover, useNotifications } from '@thekestongroup/ui'
import { ref, watch } from 'vue'
import { api, ApiError, type Passkey } from '../lib/api'
import { loadMe } from '../lib/session'
import { useUnsaved } from '../lib/unsaved'

/** Renaming or removing one passkey or security key. */
const open = defineModel<boolean>('open', { default: false })
const props = defineProps<{ passkey?: Passkey }>()
const emit = defineEmits<{ changed: [] }>()
const { notify } = useNotifications()

const name = ref('')
const password = ref('')
const needsPassword = ref(false)
const error = ref<string>()
const passwordError = ref<string>()
const saving = ref<ButtonStatus>('idle')
const removing = ref<ButtonStatus>('idle')

watch(open, (isOpen) => {
  if (!isOpen) return
  name.value = props.passkey?.name ?? ''
  password.value = ''
  needsPassword.value = false
  error.value = passwordError.value = undefined
  saving.value = removing.value = 'idle'
})

const fail = (title: string, e: unknown) =>
  notify({ type: 'error', title, description: e instanceof Error ? e.message : String(e) })

async function save() {
  error.value = name.value.trim() ? undefined : 'Enter a name'
  if (error.value || !props.passkey) return
  saving.value = 'loading'
  try {
    await api.renamePasskey(props.passkey.id, name.value.trim())
    emit('changed')
    open.value = false
  } catch (e) {
    saving.value = 'idle'
    if (e instanceof ApiError && e.field === 'name') error.value = e.message
    else fail("Couldn't rename it", e)
  }
}

async function remove() {
  if (!props.passkey) return
  passwordError.value = undefined
  if (needsPassword.value && !password.value) {
    passwordError.value = 'Enter your password'
    return
  }
  removing.value = 'loading'
  try {
    await api.removePasskey(props.passkey.id, needsPassword.value ? password.value : undefined)
    await loadMe(true)
    emit('changed')
    open.value = false
    notify({ title: 'Passkey removed', description: `${props.passkey.name} can't be used to sign in any more.` })
  } catch (e) {
    removing.value = 'idle'
    if (e instanceof ApiError && e.code === 'reauthenticate') {
      needsPassword.value = true
      passwordError.value = e.message
    } else if (e instanceof ApiError && e.field === 'password') {
      passwordError.value = e.message
    } else {
      fail("Couldn't remove it", e)
    }
  }
}

// Closing with changes asks first.
const unsaved = useUnsaved(open, () => [name.value, password.value])
</script>

<template>
  <Slideover
    :unsaved-changes="unsaved"
    v-model:open="open"
    title="Edit passkey"
    description="Remove it if you've lost the device or security key, or don't use it any more."
    initial-focus="auto"
  >
    <template #body>
      <form class="flex flex-col gap-4" novalidate @submit.prevent="save">
        <Input v-model="name" label="Name" :max-length="64" :error-text="error" />
        <InputPassword
          v-if="needsPassword"
          v-model="password"
          label="Your password"
          helper="You signed in a while ago, so confirm it's you before removing this passkey."
          autocomplete="current-password"
          :error-text="passwordError"
        />
        <button type="submit" class="hidden" tabindex="-1" aria-hidden="true" />
      </form>
    </template>
    <template #footer="{ close }">
      <Button variant="danger" :status="removing" :disabled="saving !== 'idle'" loading-text="Removing" @click="remove">
        Remove
      </Button>
      <Button :disabled="saving !== 'idle' || removing !== 'idle'" @click="close">Cancel</Button>
      <Button variant="primary" :status="saving" :disabled="removing !== 'idle'" loading-text="Saving" @click="save">
        Save
      </Button>
    </template>
  </Slideover>
</template>
