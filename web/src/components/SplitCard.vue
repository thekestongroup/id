<script setup lang="ts">
import { BadgeCheck } from '@lucide/vue'
import { Avatar, Card, Link } from '@thekestongroup/ui'
import type { ClientView } from '../lib/api'
import BrandMark from './BrandMark.vue'

/**
 * The wide, two-column card of Keston ID's main pages (Sign in, Choose an
 * account), for KestonIdPage's `wide` layout.
 *
 * Left: the app's logo (its initials if it has none; the Keston ID mark
 * without an app), the page's heading, "to continue to <app>" and the
 * verification line. Right (default slot): the form or list. One column on
 * narrow screens. Footer: "Sign in with Keston ID", and the app's privacy and
 * terms links. Full screen on phones, without the card.
 *
 * Slots: `top`, a small link above the logo (e.g. back to the signed-in
 * accounts); `aside`, at the bottom of the left column on wide screens (so
 * the card isn't taller than it needs to be) and under the right column on
 * phones.
 */
defineProps<{
  client?: ClientView
  /** The page's heading, e.g. "Sign in". */
  title: string
  /** Under the heading when there's no app, e.g. "to your Keston account". */
  intro?: string
}>()
</script>

<template>
  <!-- On phones it isn't a card: no border, corners or shadow, and the page
       behind it is the same colour (KestonIdPage), so it fills the screen. -->
  <Card padding="none" class="max-sm:rounded-none max-sm:border-0 max-sm:shadow-none">
    <!-- Generous padding: 24px on phones, 40px from tablet up. -->
    <div class="grid gap-8 p-6 sm:p-10 md:grid-cols-[2fr_3fr] md:grid-rows-[auto_1fr] md:gap-x-12">
      <!-- Left: the app, and what this page is for. -->
      <div class="flex flex-col items-start gap-5">
        <div v-if="$slots.top" class="text-sm"><slot name="top" /></div>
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
          <h1 tabindex="-1" class="text-2xl font-bold outline-none">{{ title }}</h1>
          <p v-if="client" class="text-base">
            to continue to <span class="font-bold">{{ client.name }}</span>
          </p>
          <p v-else-if="intro" class="text-base">{{ intro }}</p>
          <p v-if="client && client.verification !== 'none'" class="mt-1 flex items-center gap-1 text-sm text-ink/65">
            <BadgeCheck class="size-4 shrink-0 text-primary-fg" aria-hidden="true" />
            Verified by The Keston Group
          </p>
          <p v-else-if="client" class="mt-1 text-sm text-ink/65">An app by {{ client.publisher }}</p>
        </div>
      </div>

      <!-- Right: what you do on this page. -->
      <div class="flex flex-col gap-4 md:col-start-2 md:row-span-2 md:row-start-1">
        <slot />
      </div>

      <!-- Bottom left on wide screens, last on phones. -->
      <div v-if="$slots.aside" class="flex flex-col gap-4 md:col-start-1 md:row-start-2 md:self-end">
        <slot name="aside" />
      </div>
    </div>

    <!-- Who's signing you in, and the app's small print: the same side
         padding as the content, so the edges line up. -->
    <div
      class="flex flex-col gap-2 border-t border-ink/10 px-6 py-4 text-sm text-ink/65 sm:flex-row sm:items-center sm:justify-between sm:px-10"
    >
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
</template>
