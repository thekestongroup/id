<script setup lang="ts">
import idLogo from '../assets/brand/id-logo.svg'
import idLogoWhite from '../assets/brand/id-mono-white.svg'
import kestonLogo from '../assets/brand/keston-logo.svg'
import kestonLogoWhite from '../assets/brand/keston-mono-white.svg'

/**
 * A Keston mark from the brand pack (keston-brand.zip): Keston ID's (cobalt,
 * with the keyhole) or The Keston Group's. Full colour in light mode, the
 * one-colour white version in dark mode, as the brand guide says.
 *
 * Decorative: always put the name beside it ("Keston ID"), which is what
 * screen readers read. Never stretch it; the class sets its size, e.g. size-8.
 */
defineProps<{ brand: 'id' | 'keston' }>()

const marks = {
  id: { light: idLogo, dark: idLogoWhite },
  keston: { light: kestonLogo, dark: kestonLogoWhite }
}
</script>

<template>
  <span class="inline-flex shrink-0">
    <img :src="marks[brand].light" alt="" class="size-full dark:hidden" />
    <img :src="marks[brand].dark" alt="" class="hidden size-full dark:block" />
  </span>
</template>
