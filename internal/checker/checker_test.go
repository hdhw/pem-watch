package checker

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"strings"
	"testing"
	"time"
)

var testNow = time.Date(2026, 1, 2, 12, 0, 0, 0, time.UTC)

func certificatePEM(t *testing.T, notBefore, notAfter time.Time) []byte {
	t.Helper()
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "little-local.test"},
		NotBefore: notBefore, NotAfter: notAfter,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, public, private)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

func TestDateStatusesAndThresholdBoundaries(t *testing.T) {
	cases := []struct {
		name   string
		before time.Time
		after  time.Time
		days   int
		status string
	}{
		{"healthy", testNow.Add(-time.Hour), testNow.Add(31 * 24 * time.Hour), 30, "valid"},
		{"just outside", testNow.Add(-time.Hour), testNow.Add(30*24*time.Hour + time.Second), 30, "valid"},
		{"threshold inclusive", testNow.Add(-time.Hour), testNow.Add(30 * 24 * time.Hour), 30, "expiring"},
		{"expired now", testNow.Add(-time.Hour), testNow, 30, "expired"},
		{"expired yesterday", testNow.Add(-48 * time.Hour), testNow.Add(-24 * time.Hour), 30, "expired"},
		{"future", testNow.Add(time.Hour), testNow.Add(24 * time.Hour), 30, "not-yet-valid"},
		{"zero window", testNow, testNow.Add(time.Second), 0, "valid"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			bundle, err := Inspect(certificatePEM(t, tc.before, tc.after), testNow, tc.days)
			if err != nil {
				t.Fatal(err)
			}
			if len(bundle.Certificates) != 1 || bundle.Certificates[0].Status != tc.status {
				t.Fatalf("unexpected certificate report: %+v", bundle)
			}
			if bundle.Certificates[0].Subject != "CN=little-local.test" {
				t.Fatalf("missing public subject: %+v", bundle.Certificates[0])
			}
		})
	}
}

func TestFractionalDaysAndFarFutureAreNotDurationClamped(t *testing.T) {
	for _, tc := range []struct {
		after time.Time
		want  float64
	}{
		{testNow.Add(36 * time.Hour), 1.5},
		{time.Date(9999, 1, 1, 12, 0, 0, 0, time.UTC), 2912077},
	} {
		bundle, err := Inspect(certificatePEM(t, testNow, tc.after), testNow, 0)
		if err != nil {
			t.Fatal(err)
		}
		if got := bundle.Certificates[0].DaysRemaining; got != tc.want {
			t.Fatalf("days remaining %v, want %v", got, tc.want)
		}
	}
}

func TestBundleCRLFBOMAndIgnoredBlocks(t *testing.T) {
	certificate := certificatePEM(t, testNow, testNow.Add(90*24*time.Hour))
	secret := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: []byte("PRIVATE_MATERIAL_NEVER_REPORT")})
	data := append([]byte{0xef, 0xbb, 0xbf}, secret...)
	data = append(data, certificate...)
	data = append(data, certificate...)
	data = bytes.ReplaceAll(data, []byte{'\n'}, []byte{'\r', '\n'})
	bundle, err := Inspect(data, testNow, 30)
	if err != nil {
		t.Fatal(err)
	}
	if bundle.IgnoredBlocks != 1 || len(bundle.Certificates) != 2 || bundle.Certificates[0].Block != 2 {
		t.Fatalf("unexpected bundle report: %+v", bundle)
	}
}

func TestMalformedInputNeverSkipsToALaterValidCertificate(t *testing.T) {
	valid := certificatePEM(t, testNow, testNow.Add(time.Hour))
	invalidCertificate := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: []byte("not DER")})
	certificateWithHeaders := pem.EncodeToMemory(&pem.Block{
		Type: "CERTIFICATE", Headers: map[string]string{"Comment": "secret-value"}, Bytes: []byte("not DER"),
	})
	cases := [][]byte{
		nil,
		[]byte("plain-secret-text"),
		[]byte("-----BEGIN -----\nAA==\n-----END -----"),
		[]byte("-----BEGIN CERTIFICATE-----\n?bad-base64\n-----END CERTIFICATE-----\n" + string(valid)),
		[]byte("-----BEGIN CERTIFICATE-----\n" + string(valid)),
		[]byte("-----BEGIN CERTIFICATE-----\nAA==\n-----END WRONG-----\n"),
		append([]byte("preamble-secret\n"), valid...),
		append(append([]byte{}, valid...), []byte("trailing-secret")...),
		invalidCertificate,
		certificateWithHeaders,
	}
	for index, data := range cases {
		_, err := Inspect(data, testNow, 30)
		if err == nil {
			t.Errorf("case %d accepted malformed input", index)
		} else if strings.Contains(err.Error(), "secret") || strings.Contains(err.Error(), "bad-base64") {
			t.Errorf("case %d leaked source content: %v", index, err)
		}
	}
}

func TestPrivateKeyOnlyAndInvalidThresholdsFail(t *testing.T) {
	private := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: []byte("not-secret-fixture")})
	bundle, err := Inspect(private, testNow, 30)
	if err == nil || bundle.IgnoredBlocks != 1 || len(bundle.Certificates) != 0 {
		t.Fatalf("unexpected no-certificate result: %+v, %v", bundle, err)
	}
	for _, days := range []int{-1, MaxWarningDays + 1} {
		if _, err := Inspect(nil, testNow, days); err == nil {
			t.Fatalf("invalid threshold accepted: %d", days)
		}
	}
}
