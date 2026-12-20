package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func write(t *testing.T, name, content string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestDefaultsRequirePostQuantum(t *testing.T) {
	t.Parallel()
	cfg, err := Load("", nil)
	if err != nil {
		t.Fatal(err)
	}
	if !cfg.Server.TLS.RequirePostQuantum || !cfg.Database.RequirePostQuantum {
		t.Fatalf("post-quantum key exchange must be required by default: %+v", cfg)
	}

}

func TestFileThenEnvironment(t *testing.T) {
	t.Parallel()
	path := write(t, "katra.yaml", `
server:
  listen: ":9000"
database:
  url: postgres://from-file
  max_conns: 4
log:
  format: text
`)
	cfg, err := Load(path, []string{
		"KATRA_SERVER_LISTEN=:9443",
		"KATRA_DATABASE_REQUIRE_POST_QUANTUM=false",
		"OTHER_VAR=ignored",
	})
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Server.Listen != ":9443" {
		t.Errorf("listen = %q, environment should win over the file", cfg.Server.Listen)
	}
	if cfg.Database.URL != "postgres://from-file" || cfg.Database.MaxConns != 4 {
		t.Errorf("file values lost: %+v", cfg.Database)
	}
	if cfg.Database.RequirePostQuantum {
		t.Error("KATRA_DATABASE_REQUIRE_POST_QUANTUM=false was not applied")
	}
	if cfg.Log.Format != "text" || cfg.Log.Level != "info" {
		t.Errorf("log = %+v, want text format and default level", cfg.Log)
	}

}

func TestSecretFromFile(t *testing.T) {
	t.Parallel()
	secret := write(t, "db-url", "postgres://from-secret-file\n")
	cfg, err := Load("", []string{"KATRA_DATABASE_URL_FILE=" + secret})
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Database.URL != "postgres://from-secret-file" {
		t.Fatalf("url = %q", cfg.Database.URL)
	}

}

func TestRejects(t *testing.T) {
	t.Parallel()
	secret := write(t, "db-url", "x")
	cases := map[string]struct {
		file string
		env  []string
		want string
	}{
		"unknown yaml key":    {file: "databse:\n  url: x\n", want: "databse"},
		"unknown env var":     {env: []string{"KATRA_DATABSE_URL=x"}, want: "KATRA_DATABSE_URL"},
		"value and file both": {env: []string{"KATRA_DATABASE_URL=x", "KATRA_DATABASE_URL_FILE=" + secret}, want: "both set"},
		"bad bool":            {env: []string{"KATRA_SERVER_TLS_REQUIRE_POST_QUANTUM=maybe"}, want: "not a boolean"},
		"half a certificate":  {env: []string{"KATRA_SERVER_TLS_CERT_FILE=/c.pem"}, want: "set together"},
		"bad log level":       {env: []string{"KATRA_LOG_LEVEL=loud"}, want: "log.level"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			path := ""
			if tc.file != "" {
				path = write(t, "katra.yaml", tc.file)
			}
			_, err := Load(path, tc.env)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err = %v, want it to mention %q", err, tc.want)
			}
		})
	}

}

func TestDurationsAndLists(t *testing.T) {
	t.Parallel()
	cfg, err := Load("", []string{
		"KATRA_SESSIONS_IDLE_TIMEOUT=2h",
		"KATRA_SERVER_TRUSTED_PROXIES=10.0.0.0/8, 192.0.2.1,",
	})
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Sessions.IdleTimeout.String() != "2h0m0s" {
		t.Fatalf("idle = %s", cfg.Sessions.IdleTimeout)
	}
	if strings.Join(cfg.Server.TrustedProxies, "|") != "10.0.0.0/8|192.0.2.1" {
		t.Fatalf("proxies = %q", cfg.Server.TrustedProxies)
	}
	for _, env := range []string{
		"KATRA_SESSIONS_IDLE_TIMEOUT=7d",           // not a Go duration
		"KATRA_SESSIONS_IDLE_TIMEOUT=10000h",       // longer than absolute
		"KATRA_SERVER_TRUSTED_PROXIES=10.0.0.0/33", // not a CIDR
	} {
		if _, err := Load("", []string{env}); err == nil {
			t.Errorf("%s accepted", env)
		}
	}
	path := write(t, "k.yaml", "sessions:\n  idle_timeout: 30m\nserver:\n  trusted_proxies: [10.0.0.1]\n")
	if cfg, err := Load(path, nil); err != nil || cfg.Sessions.IdleTimeout.Minutes() != 30 || cfg.Server.TrustedProxies[0] != "10.0.0.1" {
		t.Fatalf("from YAML: %+v, %v", cfg.Sessions, err)
	}

}

func TestValidateServe(t *testing.T) {
	t.Parallel()
	ok := func(url, rpid string) Config {
		c := Default()
		c.Server.PublicURL, c.WebAuthn.RPID, c.Crypto.KEK = url, rpid, "k AAAA"
		return c
	}
	for _, c := range []Config{
		ok("https://identity.example.com", ""),
		ok("https://identity.example.com/", ""),
		ok("https://identity.example.com", "example.com"),
		ok("http://localhost:8080", ""),
		ok("http://127.0.0.1:8080", ""),
	} {
		if err := c.ValidateServe(); err != nil {
			t.Errorf("%s rp=%q: %v", c.Server.PublicURL, c.WebAuthn.RPID, err)
		}
	}
	for _, c := range []Config{
		ok("", ""),
		ok("http://identity.example.com", ""), // plain http off loopback
		ok("https://identity.example.com/katra", ""),
		ok("https://identity.example.com?x=1", ""),
		ok("identity.example.com", ""),
		ok("https://identity.example.com", "other.com"),
		ok("https://identity.example.com", "ample.com"), // suffix, not a parent domain
	} {
		if err := c.ValidateServe(); err == nil {
			t.Errorf("%q rp=%q accepted", c.Server.PublicURL, c.WebAuthn.RPID)
		}
	}
	noKEK := ok("https://identity.example.com", "")
	noKEK.Crypto.KEK = ""
	if err := noKEK.ValidateServe(); err == nil {
		t.Error("missing KEK accepted")
	}
	if got := ok("https://Identity.Example.com:8443", "").RPID(); got != "identity.example.com" {
		t.Errorf("RPID = %q", got)
	}

}
