// Package mail sends Keston ID's emails (sign-up codes, password resets,
// security notices) through whichever email service is configured.
//
// Nothing outside this package knows which service that is: the rest of
// Keston ID builds a Message and calls Sender.Send. Each service is one file
// here (ses.go, smtp.go), chosen by KESTON_ID_MAIL, so moving to another
// provider is a configuration change, not a code change. SMTP works with
// almost every provider (Amazon SES, Postmark, Resend, Microsoft 365…), so
// there is always a way out without writing anything new.
//
// The emails themselves (templates.go) are Keston's own: no provider-side
// templates, lists or tracking.
package mail

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/mail"
	"os"
	"strings"
	"sync"
)

// Message is one email to one person.
type Message struct {
	To      string
	Subject string
	Text    string // plain text: always sent
	HTML    string // optional HTML version of Text
}

// Sender sends an email, or says why it couldn't.
type Sender interface {
	Send(ctx context.Context, m Message) error
}

// Config is the KESTON_ID_MAIL* settings.
type Config struct {
	// "log" (default: write emails to the log, for local development),
	// "ses" (Amazon SES API) or "smtp" (any provider's SMTP relay).
	Provider string
	// The From address, e.g. Keston ID <no-reply@id.keston.co>.
	From string
	// Where replies go (optional).
	ReplyTo string
}

// FromEnv reads the provider and its settings from the environment.
func FromEnv() (Sender, Config, error) {
	c := Config{
		Provider: strings.ToLower(strings.TrimSpace(os.Getenv("KESTON_ID_MAIL"))),
		From:     envOr("KESTON_ID_MAIL_FROM", "Keston ID <no-reply@id.keston.co>"),
		ReplyTo:  os.Getenv("KESTON_ID_MAIL_REPLY_TO"),
	}
	if _, err := mail.ParseAddress(c.From); err != nil {
		return nil, c, fmt.Errorf("KESTON_ID_MAIL_FROM: %w", err)
	}
	var s Sender
	var err error
	switch c.Provider {
	case "", "log":
		c.Provider = "log"
		s = Log{}
	case "smtp":
		s, err = smtpFromEnv(c)
	case "ses":
		s, err = sesFromEnv(c)
	default:
		err = fmt.Errorf(`KESTON_ID_MAIL must be "log", "smtp" or "ses", not %q`, c.Provider)
	}
	return s, c, err
}

func envOr(key, fallback string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return fallback
}

// ErrInvalidAddress: the To address can't be sent to.
var ErrInvalidAddress = errors.New("mail: invalid address")

// check refuses addresses that could inject headers or aren't addresses.
func check(m Message) error {
	if strings.ContainsAny(m.To+m.Subject, "\r\n") {
		return ErrInvalidAddress
	}
	if _, err := mail.ParseAddress(m.To); err != nil {
		return ErrInvalidAddress
	}
	return nil
}

// ── Log: local development ───────────────────────────────────────────────

// Log writes emails to the log instead of sending them.
type Log struct{}

func (Log) Send(_ context.Context, m Message) error {
	if err := check(m); err != nil {
		return err
	}
	slog.Info("email (not sent: KESTON_ID_MAIL=log)", "to", m.To, "subject", m.Subject, "text", m.Text)
	return nil
}

// ── Recorder: tests ──────────────────────────────────────────────────────

// Recorder keeps emails in memory, for tests.
type Recorder struct {
	mu   sync.Mutex
	Sent []Message
}

func (r *Recorder) Send(_ context.Context, m Message) error {
	if err := check(m); err != nil {
		return err
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.Sent = append(r.Sent, m)
	return nil
}

// Last is the most recent email to this address, or nil.
func (r *Recorder) Last(to string) *Message {
	r.mu.Lock()
	defer r.mu.Unlock()
	for i := len(r.Sent) - 1; i >= 0; i-- {
		if strings.EqualFold(r.Sent[i].To, to) {
			m := r.Sent[i]
			return &m
		}
	}
	return nil
}

// Count is how many emails went to this address.
func (r *Recorder) Count(to string) int {
	r.mu.Lock()
	defer r.mu.Unlock()
	n := 0
	for _, m := range r.Sent {
		if strings.EqualFold(m.To, to) {
			n++
		}
	}
	return n
}
