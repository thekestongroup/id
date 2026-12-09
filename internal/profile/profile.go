// Package profile holds the rules for profile fields that people (if their
// organisation allows) and admins can change: name, username (the part of
// the email before @) and profile picture.
package profile

import (
	"bytes"
	"errors"
	"fmt"
	"image"
	_ "image/gif"
	_ "image/jpeg"
	_ "image/png"
	"net/http"
	"regexp"
	"strings"
	"time"
)

var usernameRE = regexp.MustCompile(`^[a-z0-9]([a-z0-9._-]{0,62}[a-z0-9])?$`)

const UsernameHelp = "Use lowercase letters, numbers, dots, dashes or underscores, like john.doe"

func NormaliseUsername(u string) string { return strings.ToLower(strings.TrimSpace(u)) }

func ValidUsername(u string) bool { return usernameRE.MatchString(u) }

// A username in every Keston app (@handle), unique across Keston: lowercase
// letters, numbers and underscores, 3 to 30 of them.
var handleRE = regexp.MustCompile(`^[a-z0-9_]{3,30}$`)

const HandleHelp = "Use 3 to 30 lowercase letters, numbers or underscores, like ben_keston"

// NormaliseHandle: lowercase, without spaces or a leading @.
func NormaliseHandle(h string) string {
	return strings.TrimPrefix(strings.ToLower(strings.TrimSpace(h)), "@")
}

func ValidHandle(h string) bool { return handleRE.MatchString(h) }

// HandleIsEmail: h is the part of email before the @, give or take dots,
// underscores and a number on the end (ben_blissett, benblissett2 for
// ben.blissett@…). Usernames are shown to everyone, so they mustn't give
// away the address someone gets mail at.
func HandleIsEmail(h, email string) bool {
	local, _, _ := strings.Cut(strings.ToLower(email), "@")
	l := alnum(local)
	return len(l) >= 3 && strings.TrimRight(alnum(h), "0123456789") == strings.TrimRight(l, "0123456789")
}

func alnum(s string) string {
	return strings.Map(func(r rune) rune {
		if r >= 'a' && r <= 'z' || r >= '0' && r <= '9' {
			return r
		}
		return -1
	}, strings.ToLower(s))
}

// ReservedHandle: kept for Keston itself. Only checked when someone picks
// one.
func ReservedHandle(h string) bool { return reservedHandles[h] }

var reservedHandles = map[string]bool{}

func init() {
	for _, h := range strings.Fields(`admin administrator abuse billing help hostmaster info keston kestongroup
		mail mailer_daemon no_reply noreply postmaster root security support system team webmaster`) {
		reservedHandles[h] = true
	}
}

// ValidName: not empty, not absurdly long.
func ValidName(n string) bool {
	n = strings.TrimSpace(n)
	return n != "" && len(n) <= 200
}

// MaxPictureBytes is the largest picture accepted (2 MB).
const MaxPictureBytes = 2 << 20

var ErrPicture = errors.New("Choose a PNG, JPEG or GIF picture, under 2 MB and at most 4096 pixels across")

// CheckPicture makes sure data is a real image of an allowed type and size,
// and returns its content type (from the bytes, not what the browser said).
func CheckPicture(data []byte) (string, error) {
	if len(data) == 0 || len(data) > MaxPictureBytes {
		return "", ErrPicture
	}
	contentType := http.DetectContentType(data)
	switch contentType {
	case "image/png", "image/jpeg", "image/gif":
	default:
		return "", ErrPicture
	}
	cfg, _, err := image.DecodeConfig(bytes.NewReader(data))
	if err != nil || cfg.Width < 1 || cfg.Height < 1 || cfg.Width > 4096 || cfg.Height > 4096 {
		return "", ErrPicture
	}
	return contentType, nil
}

// PictureURL is where a profile picture is served (nil: none). The version
// in the query changes with the picture, so it can be cached for long.
func PictureURL(issuer, userID string, updated *time.Time) string {
	if updated == nil {
		return ""
	}
	return fmt.Sprintf("%s/pictures/%s?v=%d", issuer, userID, updated.Unix())
}
