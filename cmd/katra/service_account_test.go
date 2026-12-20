package main

import (
	"bytes"
	"context"
	"io"
	"strings"
	"testing"

	"github.com/chroniton-labs/katra/internal/config"
	"github.com/chroniton-labs/katra/internal/store"
	"github.com/chroniton-labs/katra/internal/store/storetest"
)

func TestIntegrationServiceAccountCreate(t *testing.T) {
	// Serial: run reads its configuration from the environment (t.Setenv).
	url := storetest.URL(t)
	t.Setenv("KATRA_DATABASE_URL", url)
	t.Setenv("KATRA_SERVER_PUBLIC_URL", "https://id.example")
	t.Setenv("KATRA_LOG_LEVEL", "error")
	if err := run([]string{"migrate"}, io.Discard, io.Discard); err != nil {
		t.Fatal(err)
	}

	var out bytes.Buffer
	if err := run([]string{"service-account", "create", "--name", "terraform", "--role", "app-manager"}, &out, io.Discard); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"client_id:", "token endpoint: https://id.example/oauth2/token", "client_secret:  katra_cs_"} {
		if !strings.Contains(out.String(), want) {
			t.Fatalf("output lacks %q", want)
		}
	}

	if err := run([]string{"service-account", "create", "--name", "terraform", "--role", "auditor"}, io.Discard, io.Discard); err == nil {
		t.Fatal("a second account with the same name was created")
	}
	// A refused role leaves nothing behind.
	if err := run([]string{"service-account", "create", "--name", "boss", "--role", "owner"}, io.Discard, io.Discard); err == nil {
		t.Fatal("a service account was made owner")
	}
	st, err := store.Open(context.Background(), config.Database{URL: url, RequirePostQuantum: true}, storetest.Quiet)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	var n int
	if err := st.Pool().QueryRow(context.Background(), "SELECT count(*) FROM service_accounts").Scan(&n); err != nil || n != 1 {
		t.Fatalf("%d service accounts (%v), want 1", n, err)
	}

}
