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
	})
	return Message{To: to, Subject: subject, Text: text.String(), HTML: html.String()}
}

// One layout for every email. Inline styles only (email apps ignore
// stylesheets); it reads fine with images and styles turned off.
var page = template.Must(template.New("email").Parse(`<!doctype html>
<html lang="en-GB"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width">
<meta name="color-scheme" content="light dark"><title>{{.Subject}}</title></head>
<body style="margin:0;padding:24px;font-family:Lato,-apple-system,'Segoe UI',Helvetica,Arial,sans-serif;font-size:16px;line-height:1.5">
<div style="max-width:480px;margin:0 auto">
<p style="margin:0 0 24px;font-weight:700">Keston ID</p>
<h1 style="margin:0 0 16px;font-size:22px">{{.Heading}}</h1>
{{range .Before}}<p style="margin:0 0 16px">{{.}}</p>{{end}}
{{if .Code}}<p style="margin:0 0 16px;font-size:32px;font-weight:700;letter-spacing:6px;font-family:Menlo,Consolas,monospace">{{.Code}}</p>{{end}}
{{range .After}}<p style="margin:0 0 16px">{{.}}</p>{{end}}
<p style="margin:32px 0 0;font-size:13px;opacity:.7">Keston ID · {{.Issuer}}</p>
</div></body></html>`))
