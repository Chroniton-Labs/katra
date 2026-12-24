package web

import (
	"context"
	"encoding/json"
	"fmt"
	"html"
	"strconv"
	"strings"
)

// Branding is how an installation looks on Katra's pages (DESIGN.md section
// 11). The images are paths on Katra's origin, "" for none; the colours are
// #rrggbb, which whoever sets them has checked.
type Branding struct {
	Name       string `json:"name"`
	Logo       string `json:"logo,omitempty"`
	LogoDark   string `json:"logo_dark,omitempty"`
	Background string `json:"background,omitempty"`
	Accent     string `json:"-"`
	AccentDark string `json:"-"`
}

// brandingPlaceholder is where the web apps' index pages take it.
const brandingPlaceholder = "<!--KATRA_BRANDING-->"

// head is what the page's head holds for b: its colours, as a style element
// under the response's nonce, so the page is right from its first paint and
// the policy stays as it is; the logo as the page's icon; and the rest as
// data for the app.
func (b Branding) head(nonce string) string {
	data, _ := json.Marshal(b) // strings: cannot fail
	var out strings.Builder
	if b.Accent != "" && b.AccentDark != "" {
		light, dark := colors(b.Accent, "#ffffff", 0), colors(b.AccentDark, "#0f1115", 255)
		fmt.Fprintf(&out, `<style nonce="%s">html:root,html:root[data-theme="light"]{%s}@media (prefers-color-scheme:dark){html:root{%s}}html:root[data-theme="dark"]{%s}</style>`,
			nonce, light, dark, dark)
	}
	if b.Logo != "" {
		fmt.Fprintf(&out, `<link rel="icon" href="%s">`, html.EscapeString(b.Logo))
	}
	fmt.Fprintf(&out, `<meta name="katra-branding" content="%s">`, html.EscapeString(string(data)))
	return out.String()
}

// colors are the variables of ui/styles.css that follow the accent colour;
// hovering takes it 15% towards toward (0 black, 255 white).
func colors(accent, text string, toward int) string {
	hover := "#"
	for i := 1; i+1 < len(accent); i += 2 {
		c, _ := strconv.ParseUint(accent[i:i+2], 16, 8)
		hover += fmt.Sprintf("%02x", (int(c)*85+toward*15)/100)
	}
	return fmt.Sprintf("--accent:%s;--accent-hover:%s;--accent-text:%s;--focus:%s", accent, hover, text, accent)
}

// Brander reads the branding for a page; its error leaves the page Katra's own.
type Brander func(ctx context.Context) (Branding, error)
