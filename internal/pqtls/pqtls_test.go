package pqtls

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net"
	"testing"
	"time"
)

func selfSigned(t *testing.T) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "katra.test"},
		DNSNames:     []string{"katra.test"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

// handshake runs a TLS handshake between a server with Katra's policy and a
// client offering clientGroups, and returns the client's view.
func handshake(t *testing.T, requirePQ bool, clientGroups []tls.CurveID) (tls.ConnectionState, error) {
	t.Helper()
	srvCfg := &tls.Config{Certificates: []tls.Certificate{selfSigned(t)}}
	Apply(srvCfg, requirePQ)

	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	c, s := net.Pipe()
	defer func() { _ = c.Close() }()
	defer func() { _ = s.Close() }()
	srv := tls.Server(s, srvCfg)
	go func() { _ = srv.HandshakeContext(ctx) }()

	cli := tls.Client(c, &tls.Config{
		InsecureSkipVerify: true, //nolint:gosec // test-only self-signed peer
		CurvePreferences:   clientGroups,
	})
	err := cli.HandshakeContext(ctx)
	return cli.ConnectionState(), err
}

func TestRequirePostQuantumNegotiatesHybrid(t *testing.T) {
	t.Parallel()
	state, err := handshake(t, true, nil) // Go's client defaults offer X25519MLKEM768
	if err != nil {
		t.Fatalf("handshake: %v", err)
	}
	if state.CurveID != tls.X25519MLKEM768 {
		t.Fatalf("negotiated %s, want X25519MLKEM768", state.CurveID)
	}
	if err := Check(state, true); err != nil {
		t.Fatalf("Check: %v", err)
	}

}

func TestRequirePostQuantumRefusesClassicalClient(t *testing.T) {
	t.Parallel()
	_, err := handshake(t, true, []tls.CurveID{tls.X25519, tls.CurveP256})
	if err == nil {
		t.Fatal("classical-only client completed a handshake with a post-quantum-only server")
	}

}

func TestWithoutRequirementClassicalClientConnects(t *testing.T) {
	t.Parallel()
	state, err := handshake(t, false, []tls.CurveID{tls.X25519})
	if err != nil {
		t.Fatalf("handshake: %v", err)
	}
	if err := Check(state, true); err == nil {
		t.Fatal("Check accepted a classical key exchange when post-quantum is required")
	}
	if err := Check(state, false); err != nil {
		t.Fatalf("Check without requirement: %v", err)
	}

}
