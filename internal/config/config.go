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
	"os"
	"reflect"
	"strconv"
	"strings"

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
	Log      Log      `yaml:"log"`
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

func set(f reflect.Value, name, v string) error {
	switch f.Kind() {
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
