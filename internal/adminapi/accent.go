package adminapi

import (
	"fmt"
	"math"
	"regexp"
	"strconv"
	"strings"
)

var hexColour = regexp.MustCompile(`^#[0-9a-fA-F]{6}$`)

// accentColour checks an app's accent colour: "#RRGGBB", or "" for Keston's
// own. Keston ID's buttons use it with white text, so it must be dark enough
// for that to be readable: 4.5:1 (WCAG AA for normal text). Returns the
// colour in upper case, or a message saying what's wrong.
func accentColour(in string) (string, string) {
	v := strings.TrimSpace(in)
	if v == "" {
		return "", ""
	}
	if !strings.HasPrefix(v, "#") {
		v = "#" + v
	}
	if !hexColour.MatchString(v) {
		return "", "Enter a colour as six hex digits, e.g. #2448FF, or leave it empty"
	}
	if ratio := contrastWithWhite(v); ratio < 4.5 {
		return "", fmt.Sprintf("White text on this colour is hard to read (%.1f:1, needs 4.5:1). Choose a darker colour", ratio)
	}
	return strings.ToUpper(v), ""
}

// contrastWithWhite is the WCAG contrast ratio between white and #RRGGBB.
func contrastWithWhite(hex string) float64 {
	channel := func(i int) float64 {
		n, _ := strconv.ParseUint(hex[i:i+2], 16, 8)
		c := float64(n) / 255
		if c <= 0.04045 {
			return c / 12.92
		}
		return math.Pow((c+0.055)/1.055, 2.4)
	}
	l := 0.2126*channel(1) + 0.7152*channel(3) + 0.0722*channel(5)
	return 1.05 / (l + 0.05)
}

// AccentColour is accentColour for deploy/clients.json (`clients sync`).
func AccentColour(in string) (string, string) { return accentColour(in) }
