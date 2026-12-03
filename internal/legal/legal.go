// Package legal: The Keston Group's terms and privacy policy, which everyone
// agrees to before using Keston's software (Keston ID asks on the first
// sign-in, and again when either changes).
package legal

// Each document's version is its "Last updated" date (thekestongroup.com,
// legal-content/*.html). When a document changes, update its date here too:
// everyone is asked to agree to it again the next time they sign in or use
// Keston ID.
const (
	TermsUpdated   = "2026-11-24"
	PrivacyUpdated = "2026-11-24"

	TermsURL   = "https://thekestongroup.com/terms"
	PrivacyURL = "https://thekestongroup.com/privacy"
)

// Document names, as stored with each acceptance.
const (
	Terms   = "terms"
	Privacy = "privacy"
)
