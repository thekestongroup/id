<script setup lang="ts">
import { AtSign, ImageUp, Trash2, Undo2 } from '@lucide/vue'
import { Avatar, Button, type ButtonStatus, ConfirmDialog, FileUpload, ImageCropper, Input, Slideover, useNotifications } from '@thekestongroup/ui'
import { computed, onBeforeUnmount, reactive, ref, toRef, watch } from 'vue'
import { useI18n } from 'vue-i18n'
import { ApiError, api } from '../lib/api'
import { loadMe, me } from '../lib/session'
import { useUnsaved } from '../lib/unsaved'
import { useHandleCheck } from '../lib/handleCheck'

/**
 * Editing your own profile: only the fields your organisation lets you
 * change (name, email, profile picture). The rest aren't shown here.
 */
const open = defineModel<boolean>('open', { default: false })
const { notify } = useNotifications()
const { t } = useI18n()
const workKeys = ['jobTitle', 'department', 'office', 'phone', 'mobile'] as const
const work = reactive<Record<string, string>>({})
const workErrors = reactive<Record<string, string | undefined>>({})
// The username is always editable.
const anyEditable = computed(() => !!me.value)

const form = reactive({ name: '', username: '', handle: '' })
const errors = reactive<{ name?: string; username?: string; handle?: string; picture?: string }>({})
const status = ref<ButtonStatus>('idle')
// The username, checked as it's typed.
const handleCheck = useHandleCheck(toRef(form, 'handle'), { signedIn: true, current: () => me.value?.user.handle, email: () => me.value?.user.email })
watch(() => form.handle, () => (errors.handle = undefined))

watch(open, (isOpen) => {
  if (!isOpen || !me.value) return
  form.name = me.value.user.name
  form.username = me.value.username
  form.handle = me.value.user.handle ?? ''
  Object.assign(errors, { name: undefined, username: undefined, handle: undefined, picture: undefined })
  for (const k of workKeys) { work[k] = me.value.profile.fields[k]; workErrors[k] = undefined }
  status.value = 'idle'
})

const message = (e: unknown) => (e instanceof Error ? e.message : String(e))

async function save() {
  const m = me.value!
  const changes: Record<string, string> = {}
  if (m.editable.name && form.name.trim() !== m.user.name) changes.name = form.name.trim()
  if (m.editable.email && form.username.trim().toLowerCase() !== m.username) changes.username = form.username
  const handle = form.handle.trim().replace(/^@/, '').toLowerCase()
  if (handle !== (m.user.handle ?? '')) {
    // Still checking, or it can't be used: the field already says why.
    if (!handle) {
      errors.handle = t('handle.required')
      return
    }
    if (!handleCheck.ok.value) return
    changes.handle = handle
  }
  for (const k of workKeys) if (m.editable[k] && work[k].trim() !== m.profile.fields[k]) changes[k] = work[k].trim()
  const pictureChange = picture.value
  if (!Object.keys(changes).length && !pictureChange) {
    open.value = false
    return
  }
  status.value = 'loading'
  Object.assign(errors, { name: undefined, username: undefined, handle: undefined, picture: undefined })
  let pictureSaved = false
  try {
    // The new picture (or its removal) first: it's what they changed most visibly.
    if (pictureChange === 'remove') await api.removePicture()
    else if (pictureChange) await api.setPicture(pictureChange.file)
    if (pictureChange) {
      pictureSaved = true
      discardPicture()
    }
    if (Object.keys(changes).length) await api.updateProfile(changes)
    await loadMe(true)
    open.value = false
    notify({ type: 'success', title: 'Profile updated' })
  } catch (e) {
    if (pictureSaved) await loadMe(true).catch(() => {})
    status.value = 'idle'
    if (e instanceof ApiError && (e.field === 'name' || e.field === 'username' || e.field === 'handle')) errors[e.field] = e.message
    else if (e instanceof ApiError && e.field && (workKeys as readonly string[]).includes(e.field)) workErrors[e.field] = e.message
    else notify({ type: 'error', title: 'Couldn’t update your profile', description: message(e) })
  }
}

// Changing the picture: choosing one opens a window to crop it in; the
// cropped picture then shows here, and is uploaded with everything else
// when they press Save (removing it too).
const choosing = ref<{ url: string; type: string }>()
const cropOpen = ref(false)
const cropper = ref<InstanceType<typeof ImageCropper>>()
const cropping = ref(false)
// What Save will do to the picture: a new one (with a preview) or 'remove'.
const picture = ref<{ file: File; url: string } | 'remove'>()
// Uploaded at the size it's shown at most (Avatars are up to 256px; twice that for sharp screens).
const PICTURE_SIZE = 512

// The picture as it will be once saved.
const shownUser = computed(() => {
  const u = me.value?.user
  if (!u) return u
  if (picture.value === 'remove') return { ...u, avatar: undefined }
  if (picture.value) return { ...u, avatar: picture.value.url }
  return u
})

function stopChoosing() {
  if (choosing.value) URL.revokeObjectURL(choosing.value.url)
  choosing.value = undefined
  cropOpen.value = false
}
function discardPicture() {
  if (picture.value && picture.value !== 'remove') URL.revokeObjectURL(picture.value.url)
  picture.value = undefined
}
onBeforeUnmount(() => (stopChoosing(), discardPicture()))
watch(open, (isOpen) => !isOpen && (stopChoosing(), discardPicture()))
// Cancelling the crop window: the picture stays as it was.
watch(cropOpen, (isOpen) => !isOpen && !cropping.value && choosing.value && stopChoosing())

function choose([file]: File[]) {
  if (!file) return
  errors.picture = undefined
  if (file.size > 20 * 1024 * 1024) {
    errors.picture = t('profilePicture.tooBig')
    return
  }
  stopChoosing()
  choosing.value = { url: URL.createObjectURL(file), type: file.type }
  cropOpen.value = true
}

// "Use this picture": crop it, show it, and close the window (not uploaded yet).
async function useCropped() {
  if (!cropper.value || !choosing.value) return
  cropping.value = true
  try {
    // PNGs and GIFs may be see-through: keep them PNG. Photos as JPEG, smaller.
    const type = choosing.value.type === 'image/jpeg' ? 'image/jpeg' : 'image/png'
    const blob = await cropper.value.toBlob({ type, quality: 0.9, maxSize: PICTURE_SIZE })
    const file = new File([blob], type === 'image/jpeg' ? 'picture.jpg' : 'picture.png', { type })
    discardPicture()
    picture.value = { file, url: URL.createObjectURL(file) }
    stopChoosing()
  } catch (e) {
    errors.picture = message(e)
    stopChoosing()
  } finally {
    cropping.value = false
  }
}

function cropFailed() {
  stopChoosing()
  errors.picture = t('profilePicture.couldntOpen')
}

function removePicture() {
  discardPicture()
  picture.value = 'remove'
}

// Closing with changes asks first.
const unsaved = useUnsaved(open, () => [form, work, picture.value === 'remove' ? 'remove' : picture.value?.url])
</script>

<template>
  <Slideover :unsaved-changes="unsaved" v-model:open="open" title="Edit your profile" initial-focus="auto">
    <template #body>
      <form v-if="me" class="flex flex-col gap-6" novalidate @submit.prevent="save">
        <div v-if="me.editable.picture" class="flex flex-col gap-3">
          <p class="text-sm font-bold">{{ t('profilePicture.title') }}</p>
          <div class="flex items-center gap-4">
            <Avatar :user="shownUser!" size="xl" decorative />
            <div class="flex flex-wrap gap-2">
              <FileUpload
                size="sm"
                accept="image/png,image/jpeg,image/gif"
                :label="shownUser?.avatar ? t('profilePicture.change') : t('profilePicture.add')"
                :disabled="status !== 'idle'"
                @select="choose"
              >
                <template #leading><ImageUp /></template>
              </FileUpload>
              <Button v-if="picture" size="sm" variant="ghost" :disabled="status !== 'idle'" @click="discardPicture">
                <template #leading><Undo2 /></template>
                {{ t('profilePicture.undo') }}
              </Button>
              <Button v-else-if="me.user.avatar" size="sm" variant="ghost" :disabled="status !== 'idle'" @click="removePicture">
                <template #leading><Trash2 /></template>
                {{ t('profilePicture.remove') }}
              </Button>
            </div>
          </div>
          <p v-if="errors.picture" class="text-sm text-red-fg" role="alert">{{ errors.picture }}</p>
          <p v-else-if="picture" class="text-xs text-ink/65" role="status">{{ picture === 'remove' ? t('profilePicture.removing') : t('profilePicture.pending') }}</p>
          <p v-else class="text-xs text-ink/65">{{ t('profilePicture.helper') }}</p>
          <!-- Cropping, in a window of its own over the form. -->
          <ConfirmDialog
            v-model:open="cropOpen"
            :title="t('profilePicture.cropTitle')"
            :confirm-label="t('profilePicture.use')"
            :cancel-label="t('profilePicture.cancel')"
            :status="cropping ? 'loading' : 'idle'"
            @confirm="useCropped"
          >
            <template #description>
              <div class="flex flex-col gap-3">
                <p>{{ t('profilePicture.cropHelp') }}</p>
                <ImageCropper
                  v-if="choosing"
                  ref="cropper"
                  :src="choosing.url"
                  :aspect="1"
                  overlay="circle"
                  :label="t('profilePicture.cropLabel')"
                  @error="cropFailed"
                />
              </div>
            </template>
          </ConfirmDialog>
        </div>

        <Input v-if="me.editable.name" v-model="form.name" label="Name" autocomplete="name" :error-text="errors.name" />
        <Input
          v-if="me.editable.email"
          v-model="form.username"
          label="Email"
          autocapitalize="off"
          spellcheck="false"
          helper="You sign in with this. Your apps may need you to sign in again."
          :error-text="errors.username"
        >
          <template #trailing><span class="text-sm text-ink/65">@{{ me.domain }}</span></template>
        </Input>
        <Input
          v-model="form.handle"
          :label="t('handle.label')"
          autocapitalize="off"
          autocomplete="off"
          spellcheck="false"
          :max-length="30"
          :helper="t('handle.helper')"
          :status="handleCheck.status.value"
          :status-text="handleCheck.statusText.value"
          :error-text="errors.handle"
        >
          <template #leading><AtSign /></template>
        </Input>
        <template v-for="k in workKeys" :key="k">
          <Input
            v-if="me.editable[k]"
            v-model="work[k]"
            :label="t('workDetails.' + k)"
            :type="k === 'phone' || k === 'mobile' ? 'tel' : 'text'"
            :helper="k === 'phone' || k === 'mobile' ? t('workDetails.phoneHelper') : undefined"
            :error-text="workErrors[k]"
          />
        </template>
        <button type="submit" class="hidden" tabindex="-1" aria-hidden="true" />
      </form>
    </template>
    <template #footer="{ close }">
      <Button :disabled="status !== 'idle'" @click="close">{{ anyEditable ? 'Cancel' : 'Done' }}</Button>
      <Button v-if="anyEditable" variant="primary" :status="status" loading-text="Saving" @click="save">
        Save
      </Button>
    </template>
  </Slideover>
</template>
