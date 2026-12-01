<script setup lang="ts">
import { computed } from 'vue'
import { Avatar, Footer } from '@thekestongroup/ui'
import type { ClientView } from '../lib/api'
import { footer } from '../lib/footer'
import BrandMark from './BrandMark.vue'

/**
 * Every Keston ID page: a narrow column centred on the grey background, with
 * the branding above the card. From Keston UI's "Examples/Keston ID" stories.
 *
 * Signing in to an app (`app`): that app's logo at the top (its initials if
 * it has none) and its accent colour on the buttons, so people can see where
 * they're going. The card names the app. Keston ID's own pages: the Keston ID
 * mark and name. (Organisations' own logos come later.)
 */
const props = defineProps<{ app?: ClientView }>()

// The app's accent replaces Keston's colour for fills on this page: primary
// buttons, avatars, ticked boxes. Accent colours are only accepted when white
// text on them is readable (4.5:1), so this is safe in light and dark mode.
const accent = computed(() => (props.app?.accentColor ? { '--color-primary': props.app.accentColor } : undefined))
</script>

<template>
  <div class="flex min-h-screen flex-col bg-background text-ink" :style="accent">
    <div class="flex flex-1 flex-col items-center px-4 py-12">
      <main class="flex w-full max-w-100 flex-col gap-6">
        <!-- The app's logo: decorative, as the card says the app's name. -->
        <div v-if="app" class="flex justify-center">
          <img
            v-if="app.logoUrl"
            :src="app.logoUrl"
            alt=""
            referrerpolicy="no-referrer"
            class="size-14 rounded-lg object-contain"
          />
          <Avatar v-else :user="{ name: app.name }" size="lg" decorative />
        </div>
        <div v-else class="flex items-center justify-center gap-3">
          <BrandMark brand="id" class="size-10" />
          <span class="text-xl font-bold">Keston ID</span>
        </div>

        <slot />
      </main>
    </div>
    <!-- Help & support, Privacy Policy and Terms & Conditions, the app's version and build, and the copyright. -->
    <Footer v-bind="footer" />
  </div>
</template>
