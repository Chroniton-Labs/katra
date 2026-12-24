// Package config loads Katra's configuration: an optional YAML file, then
// KATRA_* environment variables over it (DESIGN.md section 16).
//
// Every setting has an environment variable named after its YAML path:
// server.tls.cert_file is KATRA_SERVER_TLS_CERT_FILE. Every string setting can
// also be read from a file by appending _FILE (KATRA_DATABASE_URL_FILE), which
// is how secrets should be passed: a path, not a value in the environment.
package config

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"net/url"
	"os"
	"reflect"
	"strconv"
	"strings"
	"time"

	"go.yaml.in/yaml/v3"
)

// EnvPrefix starts every environment variable Katra reads.
const EnvPrefix = "KATRA_"

// FileEnv names the config file when --config is not given.
const FileEnv = "KATRA_CONFIG"

// Config is Katra's whole configuration.
type Config struct {
	Server   Server   `yaml:"server"`
	Database Database `yaml:"database"`
	Crypto   Crypto   `yaml:"crypto"`
	Sessions Sessions `yaml:"sessions"`
	WebAuthn WebAuthn `yaml:"webauthn"`
	OIDC     OIDC     `yaml:"oidc"`
	Console  Console  `yaml:"console"`
	Icons    Icons    `yaml:"icons"`
	Log      Log      `yaml:"log"`
}

// Console configures the built-in console client (DESIGN.md section 11).
type Console struct {
	// Enabled serves the console under /console/ and lets people sign in to
	// it, and so use the management API. When false /console/ is not found
	// and the authorization endpoint refuses the console like a disabled
	// application; service accounts are unaffected.
	Enabled bool `yaml:"enabled"`
}

// Icons configures launcher icons (DESIGN.md section 11).
type Icons struct {
	// Library lets those who may change applications choose icons from the
	// selfh.st library, which Katra fetches from cdn.jsdelivr.net when they
	// look for one, and keeps. Off by default: Katra then never connects to the internet for
	// itself, and icons are uploaded.
	Library bool `yaml:"library"`
}

// OIDC configures the OpenID Connect provider.
type OIDC struct {
	// RequirePostQuantum gives tokens only to applications that sign with
	// ML-DSA-65, whatever their access policy says. Off by default: most
	// applications verify RS256 and little else.
	RequirePostQuantum bool `yaml:"require_post_quantum"`
}

// Sessions sets how long a sign-in lasts in a browser.
type Sessions struct {
	// IdleTimeout ends a session not used for this long.
	IdleTimeout time.Duration `yaml:"idle_timeout"`
	// AbsoluteTimeout ends a session this long after sign-in, however busy.
	AbsoluteTimeout time.Duration `yaml:"absolute_timeout"`
}

// WebAuthn configures passkeys.
type WebAuthn struct {
	// RPID is the passkey domain. Passkeys are bound to it for good: changing
	// it means everyone enrolls again. Defaults to the host of
	// server.public_url, the narrowest choice.
	RPID string `yaml:"rp_id"`
	// RPName is the name authenticators show when a passkey is created.
	RPName string `yaml:"rp_name"`
}

// Crypto holds keys that live outside the database.
type Crypto struct {
	// KEK is the key ring that encrypts sensitive columns (see package kek).
	// Pass it as a file: KATRA_CRYPTO_KEK_FILE. `katra kek generate` makes a
	// key. Required by `katra serve`; migrations do not need it.
	KEK string `yaml:"kek"`
}

// Server is the HTTP listener.
type Server struct {
	// Listen is the address to listen on, host:port.
	Listen string `yaml:"listen"`
	TLS    TLS    `yaml:"tls"`
	// PublicURL is the address people and applications reach Katra at, e.g.
	// https://identity.example.com. Its origin is the OIDC issuer; only
	// requests from it may change state; its host is the default passkey
	// RP ID. Required by `katra serve`.
	PublicURL string `yaml:"public_url"`
	// TrustedProxies lists the addresses (CIDRs) of reverse proxies whose
	// X-Forwarded-For and X-Forwarded-Proto headers Katra believes. Rate
	// limits and the audit log need the real client address; trusting too
	// much lets clients choose their own. Comma-separated in the environment.
	TrustedProxies []string `yaml:"trusted_proxies"`
}

// TLS configures Katra's own TLS listener. Leave the certificate unset when a
// reverse proxy terminates TLS in front of Katra; the proxy must then
// negotiate a post-quantum key exchange itself.
type TLS struct {
	CertFile string `yaml:"cert_file"`
	KeyFile  string `yaml:"key_file"`
	// RequirePostQuantum refuses clients that cannot negotiate a post-quantum
	// key exchange. Every current browser can.
	RequirePostQuantum bool `yaml:"require_post_quantum"`
}

// Enabled reports whether Katra terminates TLS itself.
func (t TLS) Enabled() bool { return t.CertFile != "" || t.KeyFile != "" }

// Database is the PostgreSQL connection.
type Database struct {
	// URL is a PostgreSQL connection string (URL or key=value form).
	URL string `yaml:"url"`
	// RequirePostQuantum refuses a database connection whose TLS key exchange
	// is not post-quantum, and so also refuses unencrypted connections.
	RequirePostQuantum bool `yaml:"require_post_quantum"`
	// MaxConns caps the connection pool. 0 means the driver's default.
	MaxConns int32 `yaml:"max_conns"`
	// MigrateOnStart applies pending migrations when `katra serve` starts.
	MigrateOnStart bool `yaml:"migrate_on_start"`
}

// Log configures logging.
type Log struct {
	// Level is debug, info, warn or error.
	Level string `yaml:"level"`
	// Format is json or text.
	Format string `yaml:"format"`
}

// Default returns the configuration Katra uses when nothing overrides it.
// Post-quantum key exchange is required on both sides by default.
func Default() Config {
	return Config{
		Server: Server{
			Listen: ":8080",
			TLS:    TLS{RequirePostQuantum: true},
		},
		Database: Database{RequirePostQuantum: true},
		Sessions: Sessions{IdleTimeout: 7 * 24 * time.Hour, AbsoluteTimeout: 30 * 24 * time.Hour},
		WebAuthn: WebAuthn{RPName: "Katra"},
		Console:  Console{Enabled: true},
		Log:      Log{Level: "info", Format: "json"},
	}
}

// Load reads the YAML file at path (if path is not empty), then applies
// environment variables from environ (as returned by os.Environ), then
// validates the result.
func Load(path string, environ []string) (Config, error) {
	cfg := Default()
	if path != "" {
		data, err := os.ReadFile(path) //nolint:gosec // the operator chooses the config path
		if err != nil {
			return Config{}, fmt.Errorf("reading config: %w", err)
		}
		dec := yaml.NewDecoder(bytes.NewReader(data))
		dec.KnownFields(true)
		if err := dec.Decode(&cfg); err != nil && !errors.Is(err, io.EOF) {
			return Config{}, fmt.Errorf("parsing %s: %w", path, err)
		}
	}
	if err := applyEnv(&cfg, environ); err != nil {
		return Config{}, err
	}
	if err := cfg.Validate(); err != nil {
		return Config{}, err
	}
	return cfg, nil
}

// Validate checks the configuration for settings that cannot work.
func (c Config) Validate() error {
	var errs []error
	if c.Server.Listen == "" {
		errs = append(errs, errors.New("server.listen is required"))
	}
	if (c.Server.TLS.CertFile == "") != (c.Server.TLS.KeyFile == "") {
		errs = append(errs, errors.New("server.tls.cert_file and server.tls.key_file must be set together"))
	}
	for _, p := range c.Server.TrustedProxies {
		if _, err := netip.ParsePrefix(p); err != nil {
			if _, err := netip.ParseAddr(p); err != nil {
				errs = append(errs, fmt.Errorf("server.trusted_proxies: %q is not an address or CIDR", p))
			}
		}
	}
	if c.Sessions.IdleTimeout <= 0 || c.Sessions.AbsoluteTimeout <= 0 {
		errs = append(errs, errors.New("sessions.idle_timeout and sessions.absolute_timeout must be positive"))
	} else if c.Sessions.IdleTimeout > c.Sessions.AbsoluteTimeout {
		errs = append(errs, errors.New("sessions.idle_timeout must not exceed sessions.absolute_timeout"))
	}
	if c.Database.MaxConns < 0 {
		errs = append(errs, errors.New("database.max_conns must not be negative"))
	}
	switch c.Log.Level {
	case "debug", "info", "warn", "error":
	default:
		errs = append(errs, fmt.Errorf("log.level %q: want debug, info, warn or error", c.Log.Level))
	}
	switch c.Log.Format {
	case "json", "text":
	default:
		errs = append(errs, fmt.Errorf("log.format %q: want json or text", c.Log.Format))
	}
	return errors.Join(errs...)
}

// ValidateServe checks the settings `katra serve` needs beyond Validate.
func (c Config) ValidateServe() error {
	var errs []error
	if c.Server.PublicURL == "" {
		errs = append(errs, errors.New("server.public_url is required"))
	} else if u, err := c.Server.PublicOrigin(); err != nil {
		errs = append(errs, err)
	} else if c.WebAuthn.RPID != "" && !hostWithin(u.Hostname(), c.WebAuthn.RPID) {
		errs = append(errs, fmt.Errorf("webauthn.rp_id %q must be the host of server.public_url (%s) or a parent domain of it", c.WebAuthn.RPID, u.Hostname()))
	}
	if c.Crypto.KEK == "" {
		errs = append(errs, errors.New("crypto.kek is required: generate one with `katra kek generate` and pass it with KATRA_CRYPTO_KEK_FILE"))
	}
	return errors.Join(errs...)
}

// PublicOrigin parses server.public_url. It must be https, or http on a
// loopback host for development, with no path, query or fragment.
func (s Server) PublicOrigin() (*url.URL, error) {
	u, err := url.Parse(s.PublicURL)
	if err != nil || u.Host == "" {
		return nil, fmt.Errorf("server.public_url %q is not an absolute URL", s.PublicURL)
	}
	switch {
	case u.Scheme == "https":
	case u.Scheme == "http" && isLoopback(u.Hostname()):
	default:
		return nil, fmt.Errorf("server.public_url must use https (http only for localhost), got %q", s.PublicURL)
	}
	if (u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.Fragment != "" || u.User != nil {
		return nil, fmt.Errorf("server.public_url must be just scheme and host, e.g. https://identity.example.com")
	}
	return &url.URL{Scheme: u.Scheme, Host: u.Host}, nil
}

// RPID is the passkey domain in effect.
func (c Config) RPID() string {
	if c.WebAuthn.RPID != "" {
		return strings.ToLower(c.WebAuthn.RPID)
	}
	u, err := c.Server.PublicOrigin()
	if err != nil {
		return ""
	}
	return strings.ToLower(u.Hostname())
}

func hostWithin(host, domain string) bool {
	host, domain = strings.ToLower(host), strings.ToLower(domain)
	return host == domain || strings.HasSuffix(host, "."+domain)
}

func isLoopback(host string) bool {
	if host == "localhost" {
		return true
	}
	a, err := netip.ParseAddr(host)
	return err == nil && a.IsLoopback()
}

// applyEnv walks cfg and sets every field that has a KATRA_ variable, or a
// KATRA_..._FILE variable for strings.
func applyEnv(cfg *Config, environ []string) error {
	env := make(map[string]string, len(environ))
	for _, kv := range environ {
		if k, v, ok := strings.Cut(kv, "="); ok && strings.HasPrefix(k, EnvPrefix) {
			env[k] = v
		}
	}
	known := map[string]bool{FileEnv: true}
	err := walk(reflect.ValueOf(cfg).Elem(), strings.TrimSuffix(EnvPrefix, "_"), func(name string, f reflect.Value) error {
		known[name] = true
		v, ok := env[name]
		if f.Kind() == reflect.String {
			known[name+"_FILE"] = true
			if path, fok := env[name+"_FILE"]; fok {
				if ok {
					return fmt.Errorf("%s and %s_FILE are both set", name, name)
				}
				data, err := os.ReadFile(path) //nolint:gosec // the operator chooses the path
				if err != nil {
					return fmt.Errorf("%s_FILE: %w", name, err)
				}
				v, ok = strings.TrimRight(string(data), "\r\n"), true
			}
		}
		if !ok {
			return nil
		}
		return set(f, name, v)
	})
	if err != nil {
		return err
	}
	// A misspelt variable would otherwise be silently ignored.
	var unknown []string
	for k := range env {
		if !known[k] {
			unknown = append(unknown, k)
		}
	}
	if len(unknown) > 0 {
		return fmt.Errorf("unknown environment variables: %s", strings.Join(unknown, ", "))
	}
	return nil
}

func walk(v reflect.Value, prefix string, fn func(string, reflect.Value) error) error {
	t := v.Type()
	for i := range t.NumField() {
		tag, _, _ := strings.Cut(t.Field(i).Tag.Get("yaml"), ",")
		if tag == "" || tag == "-" {
			continue
		}
		name := prefix + "_" + strings.ToUpper(tag)
		f := v.Field(i)
		if f.Kind() == reflect.Struct {
			if err := walk(f, name, fn); err != nil {
				return err
			}
			continue
		}
		if err := fn(name, f); err != nil {
			return err
		}
	}
	return nil
}

var durationType = reflect.TypeFor[time.Duration]()

func set(f reflect.Value, name, v string) error {
	if f.Type() == durationType {
		d, err := time.ParseDuration(v)
		if err != nil {
			return fmt.Errorf("%s: %q is not a duration (e.g. 168h, 30m)", name, v)
		}
		f.SetInt(int64(d))
		return nil
	}
	switch f.Kind() {
	case reflect.Slice:
		if f.Type().Elem().Kind() != reflect.String {
			return fmt.Errorf("%s: unsupported setting type %s", name, f.Type())
		}
		var items []string
		for item := range strings.SplitSeq(v, ",") {
			if item = strings.TrimSpace(item); item != "" {
				items = append(items, item)
			}
		}
		f.Set(reflect.ValueOf(items))
	case reflect.String:
		f.SetString(v)
	case reflect.Bool:
		b, err := strconv.ParseBool(v)
		if err != nil {
			return fmt.Errorf("%s: %q is not a boolean", name, v)
		}
		f.SetBool(b)
	case reflect.Int32:
		n, err := strconv.ParseInt(v, 10, 32)
		if err != nil {
			return fmt.Errorf("%s: %q is not a whole number", name, v)
		}
		f.SetInt(n)
	default:
		return fmt.Errorf("%s: unsupported setting type %s", name, f.Kind())
	}
	return nil
}
