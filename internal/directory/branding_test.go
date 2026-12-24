package directory

import "testing"

func TestAccentContrast(t *testing.T) {
	t.Parallel()
	if c := Contrast("#000000", "#ffffff"); c < 20.99 || c > 21.01 {
		t.Errorf("black on white: %f, want 21", c)
	}
	// #767676 is the lightest grey that passes on white.
	if a, b := Contrast("#767676", "#ffffff"), Contrast("#777777", "#ffffff"); a < 4.5 || b >= 4.5 {
		t.Errorf("greys on white: %f and %f", a, b)
	}
	with := func(light, dark string) SettingsSpec {
		return SettingsSpec{InstallationName: "Home", AccentColor: light, AccentColorDark: dark}
	}
	for _, tc := range []struct {
		name  string
		spec  SettingsSpec
		field string
	}{
		{"Katra's own", with(DefaultAccentColor, DefaultAccentColorDark), ""},
		{"yellow on light", with("#ffd400", DefaultAccentColorDark), "accent_color"},
		{"navy on dark", with(DefaultAccentColor, "#101a60"), "accent_color_dark"},
		{"a name", with("red", DefaultAccentColorDark), "accent_color"},
		{"something else", with(DefaultAccentColor, "#fff;}x{"), "accent_color_dark"},
		{"two lines", SettingsSpec{InstallationName: "a\nb", AccentColor: DefaultAccentColor, AccentColorDark: DefaultAccentColorDark}, "installation_name"},
	} {
		err := tc.spec.checkBranding()
		inv, _ := err.(*InvalidError) //nolint:errorlint // checkBranding returns it bare
		if (err == nil) != (tc.field == "") || inv != nil && inv.Field != tc.field {
			t.Errorf("%s: %v, want a refusal of %q", tc.name, err, tc.field)
		}
	}
}

func TestInstallationName(t *testing.T) {
	t.Parallel()
	for name, ok := range map[string]bool{
		"Our home": true, "Müller & Söhne": true, "نام\u200cها": true, "🏡": true,
		"Katra\u202e": false, "Kat\u200bra": false, "\u200b": false, "a\u2028b": false, "\u3164": false, "\u200d": false,
	} {
		s := SettingsSpec{InstallationName: name, AccentColor: DefaultAccentColor, AccentColorDark: DefaultAccentColorDark}
		if err := s.checkBranding(); (err == nil) != ok {
			t.Errorf("%q: %v", name, err)
		}
	}
}
