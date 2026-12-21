package mail

import (
	"bytes"
	"html/template"
	"strings"
)

// Keston ID's emails. Short, plain and the same in every provider: a code or
// a short notice, and what to do if it wasn't you. No tracking pixels and
// no links other than to Keston ID itself.

// SignUpCode: the code that confirms someone's address while creating a
// personal account.
func SignUpCode(to, code, issuer string) Message {
	return build(to, code+" is your Keston ID code", "Confirm your email address", []string{
		"Use this code to finish creating your Keston account:",
	}, code, []string{
		"It works for 15 minutes.",
		"If you didn't try to create a Keston account, you can ignore this email: nothing happens without the code.",
	}, issuer)
}

// AlreadyRegistered: someone tried to sign up with an address that already
// has an account. Sent instead of a code, so the sign-up page never reveals
// which addresses have accounts.
func AlreadyRegistered(to, issuer string) Message {
	return build(to, "You already have a Keston account", "You already have a Keston account", []string{
		"Someone tried to create a Keston account with this email address, but there's already one.",
		"To use it, sign in at " + issuer + ". If you've forgotten your password, choose Forgotten your password? there.",
		"If this wasn't you, you can ignore this email: nothing has changed.",
	}, "", nil, issuer)
}

// ResetCode: the code for resetting a personal account's password.
func ResetCode(to, code, issuer string) Message {
	return build(to, code+" is your Keston ID code", "Reset your password", []string{
		"Use this code to choose a new password for your Keston account:",
	}, code, []string{
		"It works for 15 minutes.",
		"If you didn't ask to reset your password, you can ignore this email: your password stays the same.",
	}, issuer)
}

// PasswordChanged: a notice after a reset, so someone who didn't do it knows.
func PasswordChanged(to, issuer string) Message {
	return build(to, "Your Keston password was changed", "Your password was changed", []string{
		"The password for your Keston account was just reset, and you've been signed out everywhere.",
		"If this was you, there's nothing else to do.",
		"If it wasn't, reset your password again at " + issuer + " straight away, and turn on two-step verification in your account's Security settings.",
	}, "", nil, issuer)
}

// SecurityAlert builds a security alert email using the same layout and
// styling as Keston ID's verification code emails.
func SecurityAlert(to, subject, heading string, lines []string, issuer string) Message {
	body := make([]string, 0, len(lines)+2)
	body = append(body, lines...)
	body = append(body,
		"If this was you, there's nothing else to do.",
		"If it wasn't, sign in at "+issuer+" straight away, change your password and review your Security settings.",
	)
	return build(to, subject, heading, body, "", nil, issuer)
}

// MFAEnabledAlert notifies the user that an authenticator app was turned on.
func MFAEnabledAlert(to, issuer string) Message {
	return SecurityAlert(to, "Two-step verification was turned on", "Two-step verification was turned on", []string{
		"An authenticator app was just added to your Keston account.",
	}, issuer)
}

// MFADisabledAlert notifies the user that their authenticator app was turned off.
func MFADisabledAlert(to, issuer string) Message {
	return SecurityAlert(to, "Two-step verification was turned off", "Two-step verification was turned off", []string{
		"Your authenticator app was just removed from your Keston account, and other devices were signed out.",
	}, issuer)
}

// BackupCodesRegeneratedAlert notifies the user that new MFA backup codes were generated.
func BackupCodesRegeneratedAlert(to, issuer string) Message {
	return SecurityAlert(to, "New MFA backup codes were created", "New backup codes were created", []string{
		"A new set of backup codes was just created for your Keston account. Any earlier unused codes no longer work.",
	}, issuer)
}

// PasskeyAddedAlert notifies the user that a passkey or security key was added.
func PasskeyAddedAlert(to, name, issuer string) Message {
	detail := "A passkey was just added to your Keston account."
	if name != "" {
		detail = "The passkey “" + name + "” was just added to your Keston account."
	}
	return SecurityAlert(to, "A passkey was added to your account", "A passkey was added", []string{detail}, issuer)
}

// PasskeyRemovedAlert notifies the user that a passkey or security key was removed.
func PasskeyRemovedAlert(to, name, issuer string) Message {
	detail := "A passkey was just removed from your Keston account."
	if name != "" {
		detail = "The passkey “" + name + "” was just removed from your Keston account."
	}
	return SecurityAlert(to, "A passkey was removed from your account", "A passkey was removed", []string{detail}, issuer)
}

// NewDeviceSignInAlert notifies the user of a sign-in from an unfamiliar device or browser.
func NewDeviceSignInAlert(to, device, ip, issuer string) Message {
	where := "A new sign-in to your Keston account was just completed"
	if device != "" {
		where += " on " + device
	}
	if ip != "" {
		where += " (IP: " + ip + ")"
	}
	where += "."
	return SecurityAlert(to, "New sign-in to your Keston account", "New sign-in to your account", []string{where}, issuer)
}

func build(to, subject, heading string, before []string, code string, after []string, issuer string) Message {
	var text strings.Builder
	text.WriteString(heading + "\n\n")
	for _, p := range before {
		text.WriteString(p + "\n\n")
	}
	if code != "" {
		text.WriteString("    " + code + "\n\n")
	}
	for _, p := range after {
		text.WriteString(p + "\n\n")
	}
	text.WriteString("Keston ID · " + issuer + "\n")

	var html bytes.Buffer
	_ = page.Execute(&html, map[string]any{
		"Subject": subject, "Heading": heading, "Before": before, "Code": code, "After": after, "Issuer": issuer,
		"MSO": outlookFont,
	})
	return Message{To: to, Subject: subject, Text: text.String(), HTML: html.String()}
}

// outlookFont: Outlook on Windows only (it reads this comment), the system
// font rather than Times New Roman. Passed in, as the template drops
// comments written in it.
const outlookFont = template.HTML(`<!--[if mso]><style>body,p,h1{font-family:'Segoe UI',Arial,sans-serif !important}</style><![endif]-->`)

// FontsURL: where the brand font (Lato) is, at addresses that never change
// (the website's /fonts/). Emails stay in inboxes for years.
const FontsURL = "https://thekestongroup.com/fonts"

// One layout for every email. Inline styles (most email apps ignore
// stylesheets); it reads fine with images and styles turned off.
//
// The one stylesheet loads Lato for the apps that can (Apple Mail, Outlook
// on Mac and iOS, Samsung Mail, Thunderbird); the rest (Gmail, Outlook on
// Windows) use the system font. It's inside @media screen because Outlook
// on Windows would otherwise show Times New Roman instead of the fallback.
var page = template.Must(template.New("email").Parse(`<!doctype html>
<html lang="en-GB"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width">
<meta name="color-scheme" content="light dark"><title>{{.Subject}}</title>
<style>@media screen{
@font-face{font-family:Lato;font-style:normal;font-weight:400;font-display:swap;src:local('Lato Regular'),local('Lato-Regular'),url(` + FontsURL + `/lato-400.woff2) format('woff2');unicode-range:U+0000-00FF,U+0131,U+0152-0153,U+02BB-02BC,U+02C6,U+02DA,U+02DC,U+0304,U+0308,U+0329,U+2000-206F,U+20AC,U+2122,U+2191,U+2193,U+2212,U+2215,U+FEFF,U+FFFD}
@font-face{font-family:Lato;font-style:normal;font-weight:700;font-display:swap;src:local('Lato Bold'),local('Lato-Bold'),url(` + FontsURL + `/lato-700.woff2) format('woff2');unicode-range:U+0000-00FF,U+0131,U+0152-0153,U+02BB-02BC,U+02C6,U+02DA,U+02DC,U+0304,U+0308,U+0329,U+2000-206F,U+20AC,U+2122,U+2191,U+2193,U+2212,U+2215,U+FEFF,U+FFFD}
@font-face{font-family:Lato;font-style:normal;font-weight:400;font-display:swap;src:local('Lato Regular'),local('Lato-Regular'),url(` + FontsURL + `/lato-ext-400.woff2) format('woff2');unicode-range:U+0100-02BA,U+02BD-02C5,U+02C7-02CC,U+02CE-02D7,U+02DD-02FF,U+0304,U+0308,U+0329,U+1D00-1DBF,U+1E00-1E9F,U+1EF2-1EFF,U+2020,U+20A0-20AB,U+20AD-20C0,U+2113,U+2C60-2C7F,U+A720-A7FF}
@font-face{font-family:Lato;font-style:normal;font-weight:700;font-display:swap;src:local('Lato Bold'),local('Lato-Bold'),url(` + FontsURL + `/lato-ext-700.woff2) format('woff2');unicode-range:U+0100-02BA,U+02BD-02C5,U+02C7-02CC,U+02CE-02D7,U+02DD-02FF,U+0304,U+0308,U+0329,U+1D00-1DBF,U+1E00-1E9F,U+1EF2-1EFF,U+2020,U+20A0-20AB,U+20AD-20C0,U+2113,U+2C60-2C7F,U+A720-A7FF}
}</style>
{{.MSO}}
</head>
<body style="margin:0;padding:24px;font-family:Lato,-apple-system,'Segoe UI',Helvetica,Arial,sans-serif;font-size:16px;line-height:1.5">
<div style="max-width:480px;margin:0 auto">
<p style="margin:0 0 24px;font-weight:700">Keston ID</p>
<h1 style="margin:0 0 16px;font-size:22px">{{.Heading}}</h1>
{{range .Before}}<p style="margin:0 0 16px">{{.}}</p>{{end}}
{{if .Code}}<p style="margin:0 0 16px;font-size:32px;font-weight:700;letter-spacing:6px;font-family:Menlo,Consolas,monospace">{{.Code}}</p>{{end}}
{{range .After}}<p style="margin:0 0 16px">{{.}}</p>{{end}}
<p style="margin:32px 0 0;font-size:13px;opacity:.7">Keston ID · {{.Issuer}}</p>
</div></body></html>`))
