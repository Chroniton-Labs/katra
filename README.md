# Katra

A self-hosted identity provider: single sign-on with OpenID Connect, passkeys
first, forward-auth for apps without a login, machine identities, and
post-quantum cryptography wherever the cryptography is Katra's to choose. A
Chroniton Labs project.

**Status:** milestone M2 - the OIDC provider - built. Applications sign people
in with the authorization code flow (PKCE, consent, step-up through access
policies), with ID and access tokens signed by ML-DSA or a classical algorithm
per application, rotating refresh tokens, UserInfo, revocation, introspection,
the device flow and RP-initiated logout. Service accounts use
`client_credentials`, and the first slice of the management API configures it
all. The OpenID conformance suite runs in CI nightly and on every tag.

## Building

The toolchain is pinned with [mise](https://mise.jdx.dev) in `.mise.toml`
(Go 1.27 or newer is required: it is the first release with ML-DSA in the
standard library).

```sh
mise install
mise exec -- task --list    # build, test, lint, check, run
mise exec -- task check     # what CI runs
```

## Running

```sh
export KATRA_DATABASE_URL='postgres://katra@db.example:5432/katra?sslmode=verify-full'
katra migrate
katra serve
```

`katra.example.yaml` documents every setting. Each can also be set with a
`KATRA_*` environment variable named after its path, and string settings read
from a file with a `_FILE` suffix - use that for secrets.

By default Katra **requires a post-quantum key exchange** on both its own TLS
listener and its database connection (DESIGN.md section 14). PostgreSQL needs
OpenSSL 3.5 or newer for that; a database URL that could connect unencrypted is
refused at start-up.

- `GET /healthz` - the process is up.
- `GET /readyz` - the database answers, the schema is current, and which key
  exchange the database connection negotiated.

## Tests

`task test` runs unit tests. Integration tests also run when
`KATRATEST_DATABASE_URL` names a PostgreSQL URL whose user may create
databases: each test creates a fresh database and drops it afterwards. The
server must offer TLS 1.3 with a post-quantum group, as in production.

Put that variable in an uncommitted `.mise.local.toml`, for example:

```toml
[env]
KATRATEST_DATABASE_URL = "postgres://katra:...@dev-db.example:5432/katra?sslmode=verify-full"
```

## License

Not yet chosen; the repository is private until it is.
