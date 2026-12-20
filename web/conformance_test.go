package webui_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	katraclient "github.com/chroniton-labs/katra/client"
	"github.com/chroniton-labs/katra/internal/store/storetest"
)

// conformanceAlias is the suite's alias for Katra: its callbacks live under
// <suite>/test/a/<alias>/.
const conformanceAlias = "katra"

// TestConformance runs the OpenID Foundation conformance suite's OP plans
// (web/conformance) against the real katra binary, on a fresh database, and
// compares every module's result with the committed baselines. It runs when
// KATRATEST_CONFORMANCE is set: `task conformance`. It needs:
//
//   - CONFORMANCE_SERVER: the suite's base URL. Its API must be open
//     (fintechlabs.devmode), and the suite must reach Katra at
//     KATRATEST_CONFORMANCE_HOST.
//   - KATRATEST_CONFORMANCE_HOST: a name for Katra that both the suite and the
//     local browser resolve. It is canonicalised through DNS (search domains
//     included), and the result is Katra's issuer host and passkey RP ID, so
//     it must have a dot once canonical: browsers refuse IP addresses and
//     single-label names as passkey domains.
//   - KATRATEST_DATABASE_URL, as for the integration tests.
//
// Optional:
//
//   - KATRATEST_CONFORMANCE_CA_CERT and KATRATEST_CONFORMANCE_CA_KEY (PEM
//     files): the CA that issues Katra's certificate for this run. Without
//     them a throwaway CA is made.
//   - KATRATEST_CONFORMANCE_SERVE_DIR: hand `katra serve` to another process
//     instead of running it here. The binary, its configuration and a shell
//     environment file (env, written last) go to this directory, and the
//     other process starts `katra serve` on :8443 from them, logging to
//     katra.log there. CI uses this (see .woodpecker/conformance.yml).
//
// Katra runs with server.tls.require_post_quantum off, because the suite's
// Java TLS client cannot negotiate X25519MLKEM768. That exception is for this
// harness only; the database connection stays post-quantum.
func TestConformance(t *testing.T) {
	if os.Getenv("KATRATEST_CONFORMANCE") == "" {
		t.Skip("KATRATEST_CONFORMANCE is not set; skipping the OpenID conformance suite")
	}
	suite := strings.TrimSuffix(os.Getenv("CONFORMANCE_SERVER"), "/")
	if suite == "" {
		t.Fatal("CONFORMANCE_SERVER (the conformance suite's base URL) is not set")
	}
	name := os.Getenv("KATRATEST_CONFORMANCE_HOST")
	if name == "" {
		t.Fatal("KATRATEST_CONFORMANCE_HOST (a name for Katra that the suite and the browser resolve) is not set")
	}
	if _, err := os.Stat("dist/login/index.html"); err != nil {
		t.Fatal("the login app is not built: run `task web` first")
	}
	dbURL := storetest.URL(t)
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Hour)
	defer cancel()

	handoff := os.Getenv("KATRATEST_CONFORMANCE_SERVE_DIR")
	dir := t.TempDir()
	if handoff != "" {
		dir = handoff
		if err := os.MkdirAll(dir, 0o700); err != nil { //nolint:gosec // the directory the harness is given
			t.Fatal(err)
		}
	}
	host := canonicalHost(ctx, t, name)
	bin := buildKatra(ctx, t, dir)
	ringFile := writeKEK(t, dir, "conformance")
	ca := conformanceCA(t)
	certFile, keyFile, spki := issueLeaf(t, ca, host, dir)

	port := 8443
	if handoff == "" {
		port = freePort(t)
	}
	katraURL := fmt.Sprintf("https://%s:%d", host, port)
	katraEnv := []string{
		"KATRA_DATABASE_URL=" + dbURL,
		"KATRA_DATABASE_REQUIRE_POST_QUANTUM=true",
		"KATRA_CRYPTO_KEK_FILE=" + ringFile,
		"KATRA_SERVER_LISTEN=" + fmt.Sprintf(":%d", port),
		"KATRA_SERVER_PUBLIC_URL=" + katraURL,
		"KATRA_SERVER_TLS_CERT_FILE=" + certFile,
		"KATRA_SERVER_TLS_KEY_FILE=" + keyFile,
		// The CI-only exception: the suite's Java client has no ML-KEM.
		"KATRA_SERVER_TLS_REQUIRE_POST_QUANTUM=false",
	}
	env := append(os.Environ(), katraEnv...)

	runKatra(ctx, t, bin, env, "migrate")
	if handoff == "" {
		startKatra(ctx, t, bin, env, dir)
	} else {
		handOff(t, dir, katraEnv)
	}

	pool := x509.NewCertPool()
	pool.AddCert(ca.cert)
	client := &http.Client{
		Timeout:   30 * time.Second,
		Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS13}},
	}
	waitReady(t, client, katraURL+"/readyz", 3*time.Minute)

	apps, invitation := setUp(ctx, t, client, bin, env, katraURL, suite)

	pw := exec.CommandContext(ctx, "pnpm", "exec", "playwright", "test", "--config", "playwright.conformance.config.ts")
	pw.Env = append(env,
		"CONFORMANCE_SERVER="+suite,
		"KATRATEST_CONFORMANCE_URL="+katraURL,
		"KATRATEST_CONFORMANCE_INVITATION="+invitation,
		"KATRATEST_CONFORMANCE_ALIAS="+conformanceAlias,
		"KATRATEST_CONFORMANCE_SPKI="+spki,
		"KATRATEST_CONFORMANCE_STATE="+t.TempDir(),
		"KATRATEST_CONFORMANCE_CLIENT_ID="+apps[0].id,
		"KATRATEST_CONFORMANCE_CLIENT_SECRET="+apps[0].secret,
		"KATRATEST_CONFORMANCE_CLIENT2_ID="+apps[1].id,
		"KATRATEST_CONFORMANCE_CLIENT2_SECRET="+apps[1].secret,
	)
	pw.Stdout, pw.Stderr = os.Stdout, os.Stderr
	if err := pw.Run(); err != nil {
		t.Fatalf("playwright: %v", err)
	}
}

// canonicalHost resolves name through DNS, search domains included, and
// returns the fully qualified name it matched.
func canonicalHost(ctx context.Context, t *testing.T, name string) string {
	t.Helper()
	cname, err := net.DefaultResolver.LookupCNAME(ctx, name)
	if err != nil {
		t.Fatalf("resolving KATRATEST_CONFORMANCE_HOST %q: %v", name, err)
	}
	host := strings.TrimSuffix(cname, ".")
	if !strings.Contains(host, ".") {
		t.Fatalf("KATRATEST_CONFORMANCE_HOST %q is %q, a single label: a passkey domain needs a dot", name, host)
	}
	return host
}

// handOff gives `katra serve` to the process watching dir: it waits for the
// env file, sources it and runs dir/katra serve, logging to dir/katra.log.
func handOff(t *testing.T, dir string, katraEnv []string) {
	t.Helper()
	var b strings.Builder
	for _, kv := range katraEnv {
		k, v, _ := strings.Cut(kv, "=")
		fmt.Fprintf(&b, "%s='%s'\n", k, strings.ReplaceAll(v, "'", `'\''`))
	}
	tmp := filepath.Join(dir, "env.tmp")
	if err := os.WriteFile(tmp, []byte(b.String()), 0o600); err != nil { //nolint:gosec // see harness_test.go
		t.Fatal(err)
	}
	if err := os.Rename(tmp, filepath.Join(dir, "env")); err != nil { //nolint:gosec // see harness_test.go
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if t.Failed() {
			dumpLog(t, filepath.Join(dir, "katra.log"))
		}
	})
}

type testCA struct {
	cert *x509.Certificate
	key  any
}

// conformanceCA loads the CA named by KATRATEST_CONFORMANCE_CA_CERT and _KEY,
// or makes a throwaway one when neither is set.
func conformanceCA(t *testing.T) testCA {
	t.Helper()
	certPath, keyPath := os.Getenv("KATRATEST_CONFORMANCE_CA_CERT"), os.Getenv("KATRATEST_CONFORMANCE_CA_KEY")
	if certPath == "" && keyPath == "" {
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		tmpl := &x509.Certificate{
			SerialNumber:          serial(t),
			Subject:               pkix.Name{CommonName: "Katra conformance test CA"},
			NotBefore:             time.Now().Add(-time.Hour),
			NotAfter:              time.Now().Add(48 * time.Hour),
			KeyUsage:              x509.KeyUsageCertSign,
			BasicConstraintsValid: true,
			IsCA:                  true,
			MaxPathLenZero:        true,
		}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
		if err != nil {
			t.Fatal(err)
		}
		cert, err := x509.ParseCertificate(der)
		if err != nil {
			t.Fatal(err)
		}
		return testCA{cert: cert, key: key}
	}
	if certPath == "" || keyPath == "" {
		t.Fatal("set both KATRATEST_CONFORMANCE_CA_CERT and KATRATEST_CONFORMANCE_CA_KEY, or neither")
	}
	certBlock := readPEM(t, certPath)
	cert, err := x509.ParseCertificate(certBlock.Bytes)
	if err != nil {
		t.Fatalf("%s: %v", certPath, err)
	}
	keyBlock := readPEM(t, keyPath)
	var key any
	switch keyBlock.Type {
	case "PRIVATE KEY":
		key, err = x509.ParsePKCS8PrivateKey(keyBlock.Bytes)
	case "EC PRIVATE KEY":
		key, err = x509.ParseECPrivateKey(keyBlock.Bytes)
	default:
		err = fmt.Errorf("unexpected PEM block %q", keyBlock.Type)
	}
	if err != nil {
		t.Fatalf("%s: %v", keyPath, err)
	}
	return testCA{cert: cert, key: key}
}

func readPEM(t *testing.T, path string) *pem.Block {
	t.Helper()
	data, err := os.ReadFile(path) //nolint:gosec // a path the harness is given
	if err != nil {
		t.Fatal(err)
	}
	block, _ := pem.Decode(data)
	if block == nil {
		t.Fatalf("%s: no PEM block", path)
	}
	return block
}

func serial(t *testing.T) *big.Int {
	t.Helper()
	n, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
	if err != nil {
		t.Fatal(err)
	}
	return n
}

// issueLeaf issues Katra's server certificate for host and writes it to dir.
// It also returns the base64 SHA-256 of its public key, which the browser is
// told to accept (Chromium's --ignore-certificate-errors-spki-list), so the
// login app runs in a secure context that WebAuthn accepts.
func issueLeaf(t *testing.T, ca testCA, host, dir string) (certFile, keyFile, spki string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: serial(t),
		Subject:      pkix.Name{CommonName: host},
		DNSNames:     []string{host},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.cert, &key.PublicKey, ca.key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	certFile, keyFile = filepath.Join(dir, "tls.crt"), filepath.Join(dir, "tls.key")
	if err := os.WriteFile(certFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600); err != nil { //nolint:gosec // see harness_test.go
		t.Fatal(err)
	}
	if err := os.WriteFile(keyFile, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}), 0o600); err != nil { //nolint:gosec // see harness_test.go
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(leaf.RawSubjectPublicKeyInfo)
	return certFile, keyFile, base64.StdEncoding.EncodeToString(sum[:])
}

type suiteClient struct{ id, secret string }

// setUp registers what the suite needs, the way an operator would: a service
// account from the CLI, then the management API with its token. It returns
// the suite's two static clients, `client` and `client2`, and the synthetic
// person's enrollment link. The account is an admin: it manages applications
// and people, and one role must cover both.
func setUp(ctx context.Context, t *testing.T, client *http.Client, bin string, env []string, katraURL, suite string) ([]suiteClient, string) {
	t.Helper()
	id, secret := serviceAccount(ctx, t, bin, env, "conformance", "admin")
	api, token := managementAPI(ctx, t, client, katraURL, id, secret)

	var policy struct {
		ID string `json:"id"`
	}
	api(http.MethodPost, "/access-policies", map[string]any{
		"name":        "conformance-everyone",
		"description": "Everyone may use the conformance suite's clients.",
		"rules":       []map[string]any{{"effect": "allow", "everyone": true}},
	}, &policy)

	base := suite + "/test/a/" + conformanceAlias
	apps := make([]suiteClient, 0, 2)
	for _, name := range []string{"conformance-client", "conformance-client2"} {
		var app struct {
			ID       string `json:"id"`
			ClientID string `json:"client_id"`
		}
		api(http.MethodPost, "/applications", map[string]any{
			"name":                       name,
			"description":                "A static client of the OpenID conformance suite.",
			"type":                       "web",
			"redirect_uris":              []string{base + "/callback"},
			"post_logout_redirect_uris":  []string{base + "/post_logout_redirect"},
			"grant_types":                []string{"authorization_code", "refresh_token"},
			"scopes":                     []string{"openid", "profile", "email", "groups", "offline_access"},
			"token_endpoint_auth_method": "client_secret_basic",
			"signing_algorithm":          "RS256",
			"access_policy_id":           policy.ID,
			// Most of the Basic OP plan's requests carry no PKCE (DESIGN §7).
			"require_pkce": false,
		}, &app)
		var key struct {
			Secret string `json:"secret"`
		}
		api(http.MethodPost, "/applications/"+app.ID+"/keys", map[string]any{"kind": "secret"}, &key)
		if key.Secret == "" {
			t.Fatalf("no secret in the response creating %s's key", name)
		}
		apps = append(apps, suiteClient{id: app.ClientID, secret: key.Secret})
	}
	return apps, setUpPerson(ctx, t, client, katraURL, token)
}

// setUpPerson invites the synthetic person through the management API's Go
// client and, once they exist, gives them a verified email address, so the
// email scope has claims to release. It returns their one-time enrollment
// link, which the browser opens to create their passkey.
func setUpPerson(ctx context.Context, t *testing.T, client *http.Client, katraURL, token string) string {
	t.Helper()
	api, err := katraclient.NewClientWithResponses(katraURL+"/api/v1", katraclient.WithHTTPClient(client),
		katraclient.WithRequestEditorFn(func(_ context.Context, r *http.Request) error {
			r.Header.Set("Authorization", "Bearer "+token)
			return nil
		}))
	if err != nil {
		t.Fatal(err)
	}
	displayName := "Conformance Tester"
	inv, err := api.CreateInvitationWithResponse(ctx, katraclient.InvitationFields{
		Purpose: katraclient.Enroll,
		User:    &katraclient.NewPerson{Username: "conformance", DisplayName: &displayName},
	})
	if err != nil {
		t.Fatal(err)
	}
	if inv.JSON201 == nil {
		t.Fatalf("POST /invitations: %s: %s", inv.Status(), inv.Body) // a problem, never the link
	}
	user, err := api.PatchUserWithApplicationMergePatchPlusJSONBodyWithResponse(ctx, inv.JSON201.UserId,
		&katraclient.PatchUserParams{IfMatch: "*"},
		katraclient.PatchUserApplicationMergePatchPlusJSONRequestBody{"email": "conformance@example.org", "email_verified": true})
	if err != nil {
		t.Fatal(err)
	}
	if user.JSON200 == nil {
		t.Fatalf("PATCH /users/%s: %s: %s", inv.JSON201.UserId, user.Status(), user.Body)
	}
	return inv.JSON201.Url
}
