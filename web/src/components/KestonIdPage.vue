<script setup lang="ts">
import { Footer } from '@thekestongroup/ui'
import BrandMark from './BrandMark.vue'
import { footer } from '../lib/footer'

/**
 * Every Keston ID page: a narrow column centred on the grey background, with
 * the branding above the card. From Keston UI's "Examples/Keston ID" stories.
 *
 * Pages an app sends people to show the organisation's logo (for now always
 * The Keston Group); Keston ID's own pages show Keston ID's. Both are the
 * marks from the brand pack, with the name beside them in the page's font.
 */
withDefaults(defineProps<{ brand?: 'tkg' | 'kestonId' }>(), { brand: 'kestonId' })
</script>

<template>
  <div class="flex min-h-screen flex-col bg-background text-ink">
    <div class="flex flex-1 flex-col items-center px-4 py-12">
      <main class="flex w-full max-w-100 flex-col gap-6">
        <div class="flex items-center justify-center gap-3">
          <BrandMark :brand="brand === 'tkg' ? 'keston' : 'id'" class="size-10" />
          <span class="text-xl font-bold">{{ brand === 'tkg' ? 'The Keston Group' : 'Keston ID' }}</span>
        </div>

        <slot />
      </main>
    </div>
    <!-- Help & support, Privacy Policy and Terms & Conditions, the app's version and build, and the copyright. -->
    <Footer v-bind="footer" />
  </div>
</template>
