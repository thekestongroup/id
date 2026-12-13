<script setup lang="ts">
import { computed } from 'vue'
import { Avatar, Footer } from '@thekestongroup/ui'
import type { BrandingView, ClientView } from '../lib/api'
import { footer } from '../lib/footer'
import BrandMark from './BrandMark.vue'

/**
 * Every Keston ID page: a narrow column centred on the grey background, with
 * the branding above the card. From Keston UI's "Examples/Keston ID" stories.
 *
 * Signing in to an app (`app`): that app's logo at the top (its initials if
 * it has none) with its name beside it, outside the card, and its accent
 * colour on the buttons, so people can see where they're going. Organisational
 * branding (`branding`) overrides colours and default mark when configured.
 */
const props = defineProps<{
  app?: ClientView
  branding?: BrandingView
  /**
   * A wide, two-column card that carries its own branding (Choose an
   * account): no branding above it, and room for the card to spread out.
   */
  wide?: boolean
}>()

// The organisation's or app's accent replaces Keston's colour for fills on this
// page: primary buttons, avatars, ticked boxes.
const themeStyle = computed(() => {
  const s: Record<string, string> = {}
  const primary = props.branding?.accentColor || props.app?.accentColor
  if (primary) {
    s['--color-primary'] = primary
    s['--color-accent'] = primary
  }
  if (props.branding?.backgroundColor) s.backgroundColor = props.branding.backgroundColor
  return Object.keys(s).length ? s : undefined
})
</script>

<template>
  <!-- Wide pages on phones: no card, the page is the card's colour edge to
       edge (SplitCard drops its border), like Google's sign-in. -->
  <div :class="['flex min-h-screen flex-col bg-background text-ink', wide && 'max-sm:bg-surface']" :style="themeStyle">
    <!-- Wide cards sit in the middle of the screen; narrow ones near the top. -->
    <div :class="['flex flex-1 flex-col items-center px-4 py-12', wide && 'justify-center max-sm:justify-start max-sm:p-0']">
      <main :class="['flex w-full flex-col gap-6', wide ? 'max-w-3xl' : 'max-w-100']">
        <!-- The app's or organisation's branding: logo (decorative) and name. -->
        <template v-if="wide" />
        <div v-else-if="app" class="flex items-center justify-center gap-3">
          <img
            v-if="app.logoUrl"
            :src="app.logoUrl"
            alt=""
            referrerpolicy="no-referrer"
            class="size-10 rounded object-contain"
          />
          <Avatar v-else :user="{ name: app.name }" size="md" decorative />
          <span class="text-xl font-bold">{{ app.name }}</span>
        </div>
        <div v-else-if="branding?.logoUrl" class="flex items-center justify-center gap-3">
          <img
            :src="branding.logoUrl"
            alt=""
            referrerpolicy="no-referrer"
            class="size-10 rounded object-contain"
          />
          <span class="text-xl font-bold">{{ branding.name || 'Keston ID' }}</span>
        </div>
        <div v-else class="flex items-center justify-center gap-3">
          <BrandMark brand="id" class="size-10" />
          <span class="text-xl font-bold">Keston ID</span>
        </div>

        <slot />
      </main>
    </div>
    <!-- Help, Privacy and Terms, the app's version and build, and the copyright. -->
    <Footer v-bind="footer" />
  </div>
</template>
