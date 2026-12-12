<script setup lang="ts">
import { BadgeCheck } from '@lucide/vue'
import { Avatar, Card, Link } from '@thekestongroup/ui'
import type { BrandingView, ClientView } from '../lib/api'
import BrandMark from './BrandMark.vue'

defineProps<{
  client?: ClientView
  branding?: BrandingView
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
    <!-- One child, so the Card body's gap doesn't add to the bottom padding:
         the same space under the last button as above the first field. -->
    <div>
      <!-- Generous padding: 24px on phones, 40px from tablet up. -->
      <div class="grid gap-8 p-6 sm:p-10 md:grid-cols-[2fr_3fr] md:gap-12">
        <!-- Left: the app, and what this page is for. -->
        <div class="flex flex-col items-start gap-5">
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
          <img
            v-else-if="branding?.logoUrl"
            :src="branding.logoUrl"
            alt=""
            referrerpolicy="no-referrer"
            class="h-14 max-w-full object-contain"
          />
          <BrandMark v-else brand="id" class="size-14" />
          <div class="flex flex-col gap-1.5">
            <h1 tabindex="-1" class="text-2xl font-bold outline-none">{{ !client && branding?.signInTitle ? branding.signInTitle : title }}</h1>
            <p v-if="!client && branding?.signInSubtitle" class="text-base">{{ branding.signInSubtitle }}</p>
            <p v-else-if="client" class="text-base">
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
        <div class="flex flex-col gap-4">
          <slot />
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
        <span v-if="(client && (client.privacyUrl || client.termsUrl)) || branding?.supportUrl" class="flex flex-wrap items-center gap-x-1">
          <template v-if="branding?.supportUrl">
            <Link :href="branding.supportUrl" new-tab>Need help?</Link>
            <span v-if="client && (client.privacyUrl || client.termsUrl)" aria-hidden="true"> · </span>
          </template>
          <template v-if="client?.privacyUrl"><Link :href="client.privacyUrl" new-tab>{{ client.name }}'s privacy policy</Link></template>
          <span v-if="client?.privacyUrl && client?.termsUrl" aria-hidden="true"> · </span>
          <template v-if="client?.termsUrl">
            <Link :href="client.termsUrl" new-tab><span :class="client.privacyUrl && 'sr-only'">{{ client.name }}'s </span>terms</Link>
          </template>
        </span>
      </div>
    </div>
  </Card>
</template>
