package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

var cliNow = time.Date(2026, 1, 2, 0, 0, 0, 0, time.UTC)

func writeCertificate(t *testing.T, directory, name string, expiry time.Time) string {
	t.Helper()
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "local.test"},
		NotBefore: cliNow.Add(-24 * time.Hour), NotAfter: expiry,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, public, private)
	if err != nil {
		t.Fatal(err)
	}
	filename := filepath.Join(directory, name)
	if err := os.WriteFile(filename, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0600); err != nil {
		t.Fatal(err)
	}
	return filename
}

func TestJSONAndThresholdFindingsAcrossFiles(t *testing.T) {
	directory := t.TempDir()
	healthy := writeCertificate(t, directory, "healthy.pem", cliNow.Add(90*24*time.Hour))
	soon := writeCertificate(t, directory, "soon.pem", cliNow.Add(5*24*time.Hour))
	var stdout, stderr bytes.Buffer
	code := run([]string{"--json", "--days", "10", healthy, soon}, &stdout, &stderr, cliNow)
	if code != 1 || stderr.Len() != 0 {
		t.Fatalf("unexpected status %d: %s", code, stderr.String())
	}
	var got report
	if err := json.Unmarshal(stdout.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if got.OK || got.WarningDays != 10 || len(got.Files) != 2 || got.Files[1].Certificates[0].Status != "expiring" {
		t.Fatalf("unexpected report: %+v", got)
	}
}

func TestHealthyTextAndHelp(t *testing.T) {
	healthy := writeCertificate(t, t.TempDir(), "healthy.pem", cliNow.Add(90*24*time.Hour))
	var stdout, stderr bytes.Buffer
	if code := run([]string{healthy}, &stdout, &stderr, cliNow); code != 0 {
		t.Fatalf("healthy certificate exit %d: %s", code, stderr.String())
	}
	if !strings.Contains(stdout.String(), "valid | subject") || !strings.Contains(stdout.String(), "90.00 days remaining") {
		t.Fatalf("missing text metadata: %s", stdout.String())
	}
	stdout.Reset()
	stderr.Reset()
	if code := run([]string{"--help"}, &stdout, &stderr, cliNow); code != 0 || !strings.Contains(stderr.String(), "Usage:") {
		t.Fatalf("help failed: %d, %s", code, stderr.String())
	}
}

func TestErrorsDominateCertificateFindingsAndAllFilesAreChecked(t *testing.T) {
	directory := t.TempDir()
	expired := writeCertificate(t, directory, "expired.pem", cliNow.Add(-time.Hour))
	missing := filepath.Join(directory, "missing.pem")
	var stdout, stderr bytes.Buffer
	if code := run([]string{"--json", missing, expired}, &stdout, &stderr, cliNow); code != 2 {
		t.Fatalf("error exit %d", code)
	}
	var got report
	if err := json.Unmarshal(stdout.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if got.OK || len(got.Files) != 2 || got.Files[0].Error != "file not found" || got.Files[1].Certificates[0].Status != "expired" {
		t.Fatalf("unexpected report: %+v", got)
	}
}

func TestPrivateMaterialAndMalformedSourceAreNeverPrinted(t *testing.T) {
	directory := t.TempDir()
	filename := filepath.Join(directory, "input.pem")
	for _, input := range [][]byte{
		[]byte("PRIVATE_SOURCE_MUST_NOT_APPEAR"),
		pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: []byte("PRIVATE_SOURCE_MUST_NOT_APPEAR")}),
	} {
		if err := os.WriteFile(filename, input, 0600); err != nil {
			t.Fatal(err)
		}
		for _, args := range [][]string{{filename}, {"--json", filename}} {
			var stdout, stderr bytes.Buffer
			if code := run(args, &stdout, &stderr, cliNow); code != 2 {
				t.Fatalf("bad input exit %d", code)
			}
			if strings.Contains(stdout.String()+stderr.String(), "PRIVATE_SOURCE_MUST_NOT_APPEAR") {
				t.Fatal("source content leaked")
			}
		}
	}
}

func TestUsageErrors(t *testing.T) {
	for _, args := range [][]string{nil, {"--days", "-1", "a.pem"}, {"--days", "36501", "a.pem"},
		{"--days", "not-an-int"}, {"--days"}, {"--unknown"}} {
		var stdout, stderr bytes.Buffer
		if code := run(args, &stdout, &stderr, cliNow); code != 2 {
			t.Errorf("args %v: exit %d", args, code)
		}
		if stdout.Len() != 0 || stderr.Len() == 0 {
			t.Errorf("args %v: wrong output streams", args)
		}
	}
}
