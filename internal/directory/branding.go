package directory

import (
	"context"
	"encoding/hex"
	"math"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/chroniton-labs/katra/internal/audit"
	"github.com/chroniton-labs/katra/internal/store/db"
)

// An installation's look (DESIGN.md section 11) is settings, never templates,
// style sheets or scripts, which would undo the Content-Security-Policy.

// Katra's own look.
const (
	DefaultInstallationName = "Katra"
	DefaultAccentColor      = "#3b4fd8"
	DefaultAccentColorDark  = "#7d8cff"
)

const maxInstallationName = 40

// The surfaces an accent colour is read on, or shows text on, in each theme
// (web/src/ui/styles.css: --bg and --surface).
var (
	lightSurfaces = []string{"#f4f5f7", "#ffffff"}
	darkSurfaces  = []string{"#0f1115", "#181b21"}
)

// minContrast is WCAG 2.2 AA's for text.
const minContrast = 4.5

func (s SettingsSpec) checkBranding() error {
	n := s.InstallationName
	if !utf8.ValidString(n) || utf8.RuneCountInString(n) > maxInstallationName || strings.ContainsFunc(n, misleading) {
		return invalid("installation_name", "at most %d characters, on one line, without invisible ones", maxInstallationName)
	}
	if !strings.ContainsFunc(n, visible) {
		return invalid("installation_name", "something that can be seen")
	}
	if err := checkAccent("accent_color", s.AccentColor, "light", lightSurfaces); err != nil {
		return err
	}
	return checkAccent("accent_color_dark", s.AccentColorDark, "dark", darkSurfaces)
}

// misleading is a character that breaks the line, reorders the text around
// it or hides. The joiners stay: Persian and some emoji need them.
func misleading(r rune) bool {
	if r == '\u200c' || r == '\u200d' {
		return false
	}
	return unicode.In(r, unicode.Cc, unicode.Cf, unicode.Zl, unicode.Zp) || blank(r)
}

// blank is a letter or symbol that shows nothing: the Hangul fillers and the
// empty Braille pattern.
func blank(r rune) bool {
	return r == '\u115f' || r == '\u1160' || r == '\u3164' || r == '\uffa0' || r == '\u2800'
}

func visible(r rune) bool {
	return unicode.In(r, unicode.L, unicode.N, unicode.S, unicode.P) && !blank(r)
}

func checkAccent(field, color, theme string, surfaces []string) error {
	if _, ok := luminance(color); !ok {
		return invalid(field, "a colour as #rrggbb")
	}
	for _, surface := range surfaces {
		if c := Contrast(color, surface); c < minContrast {
			return invalid(field, "too little contrast with the %s theme's background: %.1f:1, and text needs %.1f:1", theme, math.Floor(c*10)/10, minContrast)
		}
	}
	return nil
}

// Contrast is WCAG's contrast ratio of two #rrggbb colours, from 1 to 21; 0
// if either is not one.
func Contrast(a, b string) float64 {
	x, okA := luminance(a)
	y, okB := luminance(b)
	if !okA || !okB {
		return 0
	}
	return (max(x, y) + 0.05) / (min(x, y) + 0.05)
}

// luminance is WCAG's relative luminance of a #rrggbb colour.
func luminance(color string) (float64, bool) {
	rgb, err := hex.DecodeString(strings.TrimPrefix(color, "#"))
	if err != nil || len(rgb) != 3 || !strings.HasPrefix(color, "#") {
		return 0, false
	}
	var l float64
	for i, weight := range []float64{0.2126, 0.7152, 0.0722} {
		c := float64(rgb[i]) / 255
		if c <= 0.04045 {
			c /= 12.92
		} else {
			c = math.Pow((c+0.055)/1.055, 2.4)
		}
		l += weight * c
	}
	return l, true
}

// The images an installation may have.
const (
	ImageLogo       = "logo"
	ImageLogoDark   = "logo-dark"
	ImageBackground = "background"
)

// SetSettingsImage makes an image, which CheckIcon must accept, one of the
// installation's, if the settings are still at version; no data removes it.
func (d *Directory) SetSettingsImage(ctx context.Context, actor audit.Actor, image string, version int64, contentType string, data []byte) (Settings, error) {
	var img *iconImage
	if data != nil {
		var err error
		if img, err = newIconImage(IconUpload{ContentType: contentType, Data: data}); err != nil {
			return Settings{}, err
		}
	}
	var out Settings
	err := d.tx(ctx, func(q *db.Queries) error {
		var cur db.Setting
		r, err := changeIcon(ctx, q, img,
			func() (*Icon, error) {
				var err error
				if cur, err = q.LockSettingsAt(ctx, version); err != nil {
					return nil, err
				}
				sum, ct := imageColumns(&cur, image)
				return iconOf(*sum, *ct), nil
			},
			func(sum []byte, contentType *string) (db.Setting, error) {
				s, ct := imageColumns(&cur, image)
				*s, *ct = sum, contentType
				return q.SetSettingsImages(ctx, db.SetSettingsImagesParams{
					Version: version, LogoSha256: cur.LogoSha256, LogoContentType: cur.LogoContentType,
					LogoDarkSha256: cur.LogoDarkSha256, LogoDarkContentType: cur.LogoDarkContentType,
					BackgroundSha256: cur.BackgroundSha256, BackgroundContentType: cur.BackgroundContentType,
				})
			},
			// There is always one: not at version is a stale version.
			func(context.Context) error { return nil })
		if err != nil {
			return err
		}
		out = SettingsFrom(r)
		ev := iconEvent(actor, "settings", "settings", img)
		ev.Action = strings.Replace(ev.Action, ".icon.", ".image.", 1)
		if ev.Details == nil {
			ev.Details = map[string]any{}
		}
		ev.Details["image"] = image
		return d.rec.Record(ctx, q, ev)
	})
	return out, err
}

// imageColumns are where s keeps image.
func imageColumns(s *db.Setting, image string) (*[]byte, **string) {
	switch image {
	case ImageLogoDark:
		return &s.LogoDarkSha256, &s.LogoDarkContentType
	case ImageBackground:
		return &s.BackgroundSha256, &s.BackgroundContentType
	}
	return &s.LogoSha256, &s.LogoContentType
}
