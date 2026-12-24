// Command katra is the Katra identity provider: the server and its
// administration commands, in one binary (DESIGN.md section 4).
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/chroniton-labs/katra/internal/api"
	"github.com/chroniton-labs/katra/internal/audit"
	"github.com/chroniton-labs/katra/internal/config"
	"github.com/chroniton-labs/katra/internal/console"
	"github.com/chroniton-labs/katra/internal/directory"
	"github.com/chroniton-labs/katra/internal/iconlibrary"
	"github.com/chroniton-labs/katra/internal/identity"
	"github.com/chroniton-labs/katra/internal/jobs"
	"github.com/chroniton-labs/katra/internal/kek"
	"github.com/chroniton-labs/katra/internal/login"
	"github.com/chroniton-labs/katra/internal/oidc"
	"github.com/chroniton-labs/katra/internal/passkey"
	"github.com/chroniton-labs/katra/internal/password"
	"github.com/chroniton-labs/katra/internal/server"
	"github.com/chroniton-labs/katra/internal/session"
	"github.com/chroniton-labs/katra/internal/signing"
	"github.com/chroniton-labs/katra/internal/store"
	sdb "github.com/chroniton-labs/katra/internal/store/db"
	"github.com/chroniton-labs/katra/internal/throttle"
	"github.com/chroniton-labs/katra/internal/version"
	"github.com/chroniton-labs/katra/internal/web"
	webui "github.com/chroniton-labs/katra/web"
)

const usage = `Usage: katra <command> [flags]

Commands:
  serve     Run the server
  migrate   Apply pending database migrations (--status to only report)
  bootstrap --username NAME [--display-name TEXT]
            On an empty installation: create the first owner and print
            their enrollment link and QR code. Never sets a password.
  bootstrap --recover-owner --username NAME
            Break-glass: a new one-time link for an existing owner, for
            someone with database access. Using it ends their sessions.
  service-account create --name NAME --role ROLE [--public-key FILE]
            Create a service account that holds ROLE (admin, user-manager,
            app-manager or auditor), for infrastructure code such as the
            Terraform provider. Prints its client ID and, unless a public
            key (JWK, for private_key_jwt) is given, a client secret, once.
  kek generate [--id ID]
            Print a new key-encryption key line for the key ring
            (crypto.kek). The ID defaults to the current year and month.
  version   Print the version

Flags for serve and migrate:
  --config PATH   YAML config file (default: $KATRA_CONFIG). Every setting can
                  also be set with a KATRA_* environment variable.
`

func main() {
	if err := run(os.Args[1:], os.Stdout, os.Stderr); err != nil {
		fmt.Fprintln(os.Stderr, "katra:", err)
		os.Exit(1)
	}
}

func run(args []string, stdout, stderr io.Writer) error {
	if len(args) == 0 {
		fmt.Fprint(stderr, usage)
		return errors.New("no command given")
	}
	cmd, args := args[0], args[1:]
	switch cmd {
	case "serve":
		return serve(args, stderr)
	case "migrate":
		return migrate(args, stdout, stderr)
	case "bootstrap":
		return bootstrap(args, stdout, stderr)
	case "kek":
		return kekCmd(args, stdout, stderr)
	case "service-account":
		return serviceAccountCmd(args, stdout, stderr)
	case "version":
		fmt.Fprintln(stdout, version.Version, version.Commit())
		return nil
	case "help", "-h", "--help":
		fmt.Fprint(stdout, usage)
		return nil
	default:
		fmt.Fprint(stderr, usage)
		return fmt.Errorf("unknown command %q", cmd)
	}
}

// load parses the common flags and loads the configuration.
func load(name string, args []string, stderr io.Writer, extra func(*flag.FlagSet)) (config.Config, *slog.Logger, error) {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(stderr)
	path := fs.String("config", os.Getenv(config.FileEnv), "YAML config file")
	if extra != nil {
		extra(fs)
	}
	if err := fs.Parse(args); err != nil {
		return config.Config{}, nil, err
	}
	cfg, err := config.Load(*path, os.Environ())
	if err != nil {
		return config.Config{}, nil, err
	}
	return cfg, newLogger(cfg.Log, stderr), nil
}

func newLogger(c config.Log, w io.Writer) *slog.Logger {
	var level slog.Level
	_ = level.UnmarshalText([]byte(c.Level)) // validated by config
	opts := &slog.HandlerOptions{Level: level}
	if c.Format == "text" {
		return slog.New(slog.NewTextHandler(w, opts))
	}
	return slog.New(slog.NewJSONHandler(w, opts))
}

func serve(args []string, stderr io.Writer) error {
	cfg, log, err := load("serve", args, stderr, nil)
	if err == nil {
		err = cfg.ValidateServe()
	}
	if err != nil {
		return err
	}
	ring, err := kek.Parse(cfg.Crypto.KEK)
	if err != nil {
		return fmt.Errorf("crypto.kek: %w", err)
	}
	origin, err := cfg.Server.PublicOrigin()
	if err != nil {
		return err
	}
	passkeys, err := passkey.New(cfg.RPID(), cfg.WebAuthn.RPName, origin, ring)
	if err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	log.Info("starting katra", "version", version.Version, "commit", version.Commit())

	db, err := store.Open(ctx, cfg.Database, log)
	if err != nil {
		return err
	}
	defer db.Close()

	all, err := store.Migrations()
	if err != nil {
		return err
	}
	if cfg.Database.MigrateOnStart {
		applied, err := db.Migrate(ctx)
		if err != nil {
			return err
		}
		for _, m := range applied {
			log.Info("applied migration", "version", m.Version, "name", m.Name)
		}
	}

	// Signing keys first: on a new installation this makes them.
	keys := signing.New(db, ring, log)
	if err := keys.Rotate(ctx); err != nil {
		return err
	}

	srv, err := server.New(cfg.Server, log,
		server.ReadyCheck{Name: "database", Check: func(ctx context.Context) (map[string]string, error) {
			if err := db.Ping(ctx); err != nil {
				log.Warn("readiness: database ping failed", "error", err)
				return nil, errors.New("database unreachable")
			}
			return map[string]string{"key_exchange": db.KeyExchange()}, nil
		}},
		server.ReadyCheck{Name: "migrations", Check: func(ctx context.Context) (map[string]string, error) {
			v, err := db.SchemaVersion(ctx)
			if err != nil {
				log.Warn("readiness: reading schema version failed", "error", err)
				return nil, errors.New("schema version unavailable")
			}
			detail := map[string]string{"schema": fmt.Sprint(v), "binary": fmt.Sprint(len(all))}
			if v < len(all) {
				return detail, store.ErrSchemaBehind
			}
			return detail, nil
		}},
		server.ReadyCheck{Name: "signing_keys", Check: keys.Ready},
	)
	if err != nil {
		return err
	}
	sessions := session.NewManager(db, cfg.Sessions.IdleTimeout, cfg.Sessions.AbsoluteTimeout)
	rec := audit.New(log)
	dir := directory.New(db, rec)
	throttles := throttle.New(db)
	provider := oidc.New(oidc.Deps{
		Issuer: origin.String(), Keys: keys, Directory: dir, Store: db, Sessions: sessions, Audit: rec, Log: log,
		RequirePostQuantum: cfg.OIDC.RequirePostQuantum, Throttle: throttles, Ring: ring,
		DisableConsole: !cfg.Console.Enabled,
	})
	provider.Register(srv)
	login.New(login.Deps{
		Store: db, Sessions: sessions, Passkeys: passkeys,
		// At most four 64 MiB Argon2id hashes at once.
		Passwords: password.NewHasher(password.Default, 4),
		Throttle:  throttles, Ring: ring, Audit: rec, Log: log,
		Authorizations: provider, Devices: provider, Logouts: provider,
	}).Register(srv)
	login.NewPages(webui.Login()).Brand(branding(dir, log)).Register(srv)
	console.NewPages(webui.Console(), cfg.Console.Enabled).Brand(branding(dir, log)).Register(srv)
	var library api.IconLibrary
	if cfg.Icons.Library {
		library = iconlibrary.New(iconlibrary.Deps{Store: db, Log: log})
	}
	api.New(api.Deps{
		Library: library,
		Dir:     dir, Tokens: provider, Revoker: provider, Store: db, Audit: rec, Log: log, PublicURL: origin,
		Passkeys: passkeys, Ring: ring,
		Configuration: api.Configuration{
			PasskeyRPID:            cfg.RPID(),
			SessionIdleTimeout:     cfg.Sessions.IdleTimeout,
			SessionAbsoluteTimeout: cfg.Sessions.AbsoluteTimeout,
			RequirePostQuantum:     cfg.OIDC.RequirePostQuantum,
			ConsoleDisabled:        !cfg.Console.Enabled,
			TLSTerminated:          cfg.Server.TLS.Enabled() && len(cfg.Server.TrustedProxies) == 0, TLSRequirePostQuantum: cfg.Server.TLS.RequirePostQuantum,
			DatabaseRequirePostQuantum: cfg.Database.RequirePostQuantum,
		},
	}).Register(srv)

	// Background work, on whichever replica holds its lock each round.
	jobsDone := make(chan struct{})
	go func() {
		defer close(jobsDone)
		jobs.New(db, log, 10*time.Minute, append(jobs.Cleanup(), keys.Task())...).Run(ctx)
	}()

	log.Info("serving", "public_url", origin.String(), "rp_id", cfg.RPID(), "kek_active", ring.ActiveID())
	err = srv.Run(ctx)
	stop() // the listener may have failed on its own: end the jobs either way
	<-jobsDone
	return err
}

func migrate(args []string, stdout, stderr io.Writer) error {
	var status bool
	cfg, log, err := load("migrate", args, stderr, func(fs *flag.FlagSet) {
		fs.BoolVar(&status, "status", false, "report the schema version without migrating")
	})
	if err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	db, err := store.Open(ctx, cfg.Database, log)
	if err != nil {
		return err
	}
	defer db.Close()
	all, err := store.Migrations()
	if err != nil {
		return err
	}
	if !status {
		applied, err := db.Migrate(ctx)
		for _, m := range applied {
			fmt.Fprintf(stdout, "applied %04d_%s\n", m.Version, m.Name)
		}
		if err != nil {
			return err
		}
	}
	v, err := db.SchemaVersion(ctx)
	if err != nil {
		return err
	}
	fmt.Fprintf(stdout, "schema version %d of %d (key exchange %s)\n", v, len(all), db.KeyExchange())
	return nil
}

func kekCmd(args []string, stdout, stderr io.Writer) error {
	sub, rest := split(args)
	if sub != "generate" {
		return errors.New("usage: katra kek generate [--id ID]")
	}
	fs := flag.NewFlagSet("kek generate", flag.ContinueOnError)
	fs.SetOutput(stderr)
	id := fs.String("id", time.Now().UTC().Format("2006-01"), "key ID")
	if err := fs.Parse(rest); err != nil {
		return err
	}
	line, err := kek.Generate(*id)
	if err != nil {
		return err
	}
	fmt.Fprintln(stdout, line)
	return nil
}

// branding reads how the installation looks, for its pages.
func branding(dir *directory.Directory, log *slog.Logger) web.Brander {
	path := func(i *directory.Icon) string {
		if i == nil {
			return ""
		}
		return i.Path()
	}
	return func(ctx context.Context) (web.Branding, error) {
		s, err := dir.GetSettings(ctx)
		if err != nil {
			log.WarnContext(ctx, "reading the installation's branding", "error", err)
			return web.Branding{}, err
		}
		b := web.Branding{
			Name: s.InstallationName,
			Logo: path(s.Logo), LogoDark: path(s.LogoDark), Background: path(s.Background),
		}
		// Katra's own colours are the style sheet's.
		if s.AccentColor != directory.DefaultAccentColor || s.AccentColorDark != directory.DefaultAccentColorDark {
			b.Accent, b.AccentDark = s.AccentColor, s.AccentColorDark
		}
		return b, nil
	}
}

func bootstrap(args []string, stdout, stderr io.Writer) error {
	var username, displayName string
	var recoverOwner bool
	cfg, log, err := load("bootstrap", args, stderr, func(fs *flag.FlagSet) {
		fs.StringVar(&username, "username", "", "the owner's username")
		fs.StringVar(&displayName, "display-name", "", "the owner's name as shown to people")
		fs.BoolVar(&recoverOwner, "recover-owner", false, "issue a new link for an existing owner")
	})
	if err != nil {
		return err
	}
	if username == "" {
		return errors.New("--username is required")
	}
	origin, err := cfg.Server.PublicOrigin()
	if err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	st, err := openCurrent(ctx, cfg, log)
	if err != nil {
		return err
	}
	defer st.Close()

	rec := audit.New(log)
	var inv identity.Invitation
	var user sdb.User
	err = st.InTx(ctx, func(q *sdb.Queries) error {
		var err error
		if recoverOwner {
			user, inv, err = identity.RecoverOwner(ctx, q, rec, username)
		} else {
			user, inv, err = identity.Bootstrap(ctx, q, rec, username, displayName)
		}
		return err
	})
	if err != nil {
		return err
	}
	link := inv.Link(origin)
	what := "Katra is ready for its first owner, " + user.Username + "."
	if recoverOwner {
		what = "A new one-time link for " + user.Username + ". Using it ends their existing sessions."
	}
	fmt.Fprintf(stdout, "%s\n\nOpen this on the device that will hold their first passkey; a phone works\nwell. It works once, and expires %s.\n\n  %s\n\n",
		what, inv.Expiry.UTC().Format("2006-01-02 15:04 MST"), link)
	if err := writeQR(stdout, link); err != nil || recoverOwner {
		return err
	}
	if !cfg.Console.Enabled {
		return nil
	}
	_, err = fmt.Fprintf(stdout, "\nThen: add a second passkey as a backup when the page offers it, and continue\nto the console, where Admin's Overview has a Getting started list: invite\nsomeone, make a group, add an app. Lost the link? Run bootstrap again with\n--recover-owner.\n")
	return err
}

// openCurrent opens the database and refuses to go on unless the schema is
// current: commands that write must not run against an older schema.
func openCurrent(ctx context.Context, cfg config.Config, log *slog.Logger) (*store.Store, error) {
	st, err := store.Open(ctx, cfg.Database, log)
	if err != nil {
		return nil, err
	}
	all, err := store.Migrations()
	if err != nil {
		st.Close()
		return nil, err
	}
	if v, err := st.SchemaVersion(ctx); err != nil {
		st.Close()
		return nil, err
	} else if v != len(all) {
		st.Close()
		return nil, fmt.Errorf("the database schema is at version %d, not %d: run `katra migrate` first", v, len(all))
	}
	return st, nil
}

func serviceAccountCmd(args []string, stdout, stderr io.Writer) error {
	sub, rest := split(args)
	if sub != "create" {
		return errors.New("usage: katra service-account create --name NAME --role ROLE [--description TEXT] [--public-key FILE]")
	}
	var name, role, description, keyFile string
	cfg, log, err := load("service-account create", rest, stderr, func(fs *flag.FlagSet) {
		fs.StringVar(&name, "name", "", "the service account's name, e.g. terraform")
		fs.StringVar(&role, "role", "", "admin, user-manager, app-manager or auditor")
		fs.StringVar(&description, "description", "", "what it is for")
		fs.StringVar(&keyFile, "public-key", "", "a public JWK file for private_key_jwt; without it, a client secret is made")
	})
	if err != nil {
		return err
	}
	if name == "" || role == "" {
		return errors.New("--name and --role are required")
	}
	var jwk []byte
	if keyFile != "" {
		if jwk, err = os.ReadFile(keyFile); err != nil { //nolint:gosec // the operator names the file
			return err
		}
	}
	origin, err := cfg.Server.PublicOrigin()
	if err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	st, err := openCurrent(ctx, cfg, log)
	if err != nil {
		return err
	}
	defer st.Close()

	dir := directory.New(st, audit.New(log))
	actor := audit.Actor{Type: audit.ActorSystem}
	sa, err := dir.CreateServiceAccount(ctx, actor, directory.ServiceAccountSpec{Name: name, Description: description})
	if err != nil {
		return err
	}
	undo := func(cause error) error {
		if err := dir.DeleteServiceAccount(context.WithoutCancel(ctx), actor, sa.ID, sa.Version); err != nil {
			return fmt.Errorf("%w (and removing the half-made service account failed: %w)", cause, err)
		}
		return cause
	}
	if _, err := dir.Grant(ctx, actor, directory.Member{Kind: directory.MemberServiceAccount, ID: sa.ID}, role); err != nil {
		return undo(err)
	}
	owner := directory.ClientOwner{ServiceAccount: &sa.ID}
	fmt.Fprintf(stdout, "Service account %s (role %s).\n\n  client_id:      %s\n  token endpoint: %s%s\n",
		sa.Name, role, sa.ID, origin, oidc.TokenPath)
	if jwk != nil {
		k, err := dir.AddPublicKey(ctx, actor, owner, jwk, "created by katra service-account create", nil)
		if err != nil {
			return undo(err)
		}
		fmt.Fprintf(stdout, "  public key:     %s (%s)\n\nAuthenticate with private_key_jwt, scope %s.\n", k.KeyID, k.Algorithm, oidc.APIAudience)
		return nil
	}
	_, secret, err := dir.AddSecret(ctx, actor, owner, "created by katra service-account create", nil)
	if err != nil {
		return undo(err)
	}
	fmt.Fprintf(stdout, "  client_secret:  %s\n\nThis is the only time the secret is shown. Authenticate with\nclient_secret_basic, scope %s.\n", secret, oidc.APIAudience)
	return nil
}

// split separates a subcommand from its arguments.
func split(args []string) (string, []string) {
	if len(args) == 0 {
		return "", nil
	}
	return args[0], args[1:]
}
