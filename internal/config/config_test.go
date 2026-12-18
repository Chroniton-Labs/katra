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
	cfg, err := Load("", nil)
	if err != nil {
		t.Fatal(err)
	}
	if !cfg.Server.TLS.RequirePostQuantum || !cfg.Database.RequirePostQuantum {
		t.Fatalf("post-quantum key exchange must be required by default: %+v", cfg)
	}
}

func TestFileThenEnvironment(t *testing.T) {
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
