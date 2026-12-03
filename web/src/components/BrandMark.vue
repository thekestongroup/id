<script setup lang="ts">
import idLogo from '../assets/brand/id-logo.svg'
import kestonLogo from '../assets/brand/keston-logo.svg'
import kestonLogoWhite from '../assets/brand/keston-mono-white.svg'

/**
 * A Keston mark from the brand pack (keston-brand.zip): Keston ID's (cobalt,
 * with the keyhole) or The Keston Group's. Keston ID's is in full colour in
 * light and dark mode; The Keston Group's is black, so it's white in dark mode.
 *
 * Decorative: always put the name beside it ("Keston ID"), which is what
 * screen readers read. Never stretch it; the class sets its size, e.g. size-8.
 */
defineProps<{ brand: 'id' | 'keston' }>()

const marks = {
  id: { light: idLogo, dark: idLogo },
  keston: { light: kestonLogo, dark: kestonLogoWhite }
}
</script>

<template>
  <span class="inline-flex shrink-0">
    <img :src="marks[brand].light" alt="" class="size-full dark:hidden" />
    <img :src="marks[brand].dark" alt="" class="hidden size-full dark:block" />
  </span>
</template>
