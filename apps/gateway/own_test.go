package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

var ours = settings{console: console, apps: "apps.example.test"}

// put writes a certificate for these names into the folder.
func put(t *testing.T, folder, issuer string, until time.Time, names ...string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	c := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: issuer}, DNSNames: names, NotBefore: until.Add(-24 * 365 * time.Hour), NotAfter: until}
	der, err := x509.CreateCertificate(rand.Reader, c, c, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	pkcs8, _ := x509.MarshalPKCS8PrivateKey(key)
	for name, b := range map[string]*pem.Block{"fullchain.pem": {Type: "CERTIFICATE", Bytes: der}, "privkey.pem": {Type: "PRIVATE KEY", Bytes: pkcs8}} {
		if err := os.WriteFile(filepath.Join(folder, name), pem.EncodeToMemory(b), 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

func TestWithoutACertificateOfTheOperatorsNothingChanges(t *testing.T) {
	for _, folder := range []string{t.TempDir(), "/does/not/exist"} {
		if o, err := openOwn(ours, folder, time.Now); o != nil || err != nil {
			t.Fatalf("%s: got %v, %v", folder, o, err)
		}
	}
}

func TestTheOperatorsCertificateIsForTheConsoleAndTheApps(t *testing.T) {
	folder := t.TempDir()
	put(t, folder, "Corp CA", time.Now().Add(time.Hour), console, "*.apps.example.test", "*.example.test")
	o, err := openOwn(ours, folder, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	for name, want := range map[string]bool{console: true, "ACCESS.example.test.": true, "wiki.apps.example.test": true, "apps.example.test": false, "a.b.apps.example.test": false, "other.example.test": false, "": false} {
		if c, err := o.certificate(&tls.ClientHelloInfo{ServerName: name}); (err == nil && c != nil) != want {
			t.Errorf("%q: certificate given: %v, want %v", name, err == nil, want)
		}
	}
}

func TestACertificateThatCantBeUsedStopsTheStartWithAReason(t *testing.T) {
	good := time.Now().Add(time.Hour)
	for reason, make := range map[string]func(string){
		"*.apps.example.test: x509": func(f string) { put(t, f, "x", good, console) },
		console + " and":            func(f string) { put(t, f, "x", good, "*.apps.example.test") },
		"it ended on":               func(f string) { put(t, f, "x", time.Now().Add(-time.Hour), console, "*.apps.example.test") },
		"privkey.pem": func(f string) {
			put(t, f, "x", good, console, "*.apps.example.test")
			os.Remove(filepath.Join(f, "privkey.pem"))
		},
		"private key does not match": func(f string) {
			put(t, f, "x", good, console, "*.apps.example.test")
			k, _ := os.ReadFile(filepath.Join(f, "privkey.pem"))
			put(t, f, "x", good, console, "*.apps.example.test")
			os.WriteFile(filepath.Join(f, "privkey.pem"), k, 0o600)
		},
		"failed to find any PEM": func(f string) {
			put(t, f, "x", good, console)
			os.WriteFile(filepath.Join(f, "fullchain.pem"), []byte("x"), 0o600)
		},
	} {
		folder := t.TempDir()
		make(folder)
		if _, err := openOwn(ours, folder, time.Now); err == nil || !strings.Contains(err.Error(), reason) {
			t.Errorf("want %q, got %v", reason, err)
		}
	}
}

func TestARenewedCertificateIsUsedWithoutARestartAndABrokenOneIsNot(t *testing.T) {
	folder, now := t.TempDir(), time.Now()
	put(t, folder, "First", now.Add(time.Hour), console, "*.apps.example.test")
	o, err := openOwn(ours, folder, func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}
	who := func() string {
		c, err := o.certificate(&tls.ClientHelloInfo{ServerName: console})
		if err != nil {
			t.Fatal(err)
		}
		return c.Leaf.Subject.CommonName
	}
	put(t, folder, "Second", now.Add(2*time.Hour), console, "*.apps.example.test")
	if got := who(); got != "First" {
		t.Fatalf("looked at the files again at once: %s", got)
	}
	now = now.Add(time.Minute)
	if got := who(); got != "Second" {
		t.Fatalf("the renewed one is not used: %s", got)
	}
	if err := os.WriteFile(filepath.Join(folder, "fullchain.pem"), []byte("half a fi"), 0o600); err != nil {
		t.Fatal(err)
	}
	now = now.Add(time.Minute)
	if got := who(); got != "Second" {
		t.Fatalf("a broken file closed the way in: %s", got)
	}
}
