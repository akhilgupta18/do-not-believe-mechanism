package main

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// own is a certificate the operator brings (a company's own authority, or a server without the internet) instead of one from Let's
// Encrypt: fullchain.pem and privkey.pem in one folder. It is read again when it changes, so renewing it needs no restart.
type own struct {
	settings
	folder string
	now    func() time.Time

	mu     sync.Mutex
	cert   *tls.Certificate
	seen   string    // which files it was read from
	looked time.Time // when they were last looked at
}

const lookEvery = 30 * time.Second

func (o *own) files() (cert, key string) {
	return filepath.Join(o.folder, "fullchain.pem"), filepath.Join(o.folder, "privkey.pem")
}

// openOwn gives nil if there is no certificate in the folder, and an error if there is one that can't be used.
func openOwn(s settings, folder string, now func() time.Time) (*own, error) {
	o := &own{settings: s, folder: folder, now: now}
	cert, key := o.files()
	_, noCert := os.Stat(cert)
	_, noKey := os.Stat(key)
	if errors.Is(noCert, fs.ErrNotExist) && errors.Is(noKey, fs.ErrNotExist) {
		return nil, nil
	}
	if err := o.load(); err != nil {
		return nil, fmt.Errorf("the certificate in %s can't be used: %w", folder, err)
	}
	o.looked = now()
	return o, nil
}

func (o *own) stamp() string {
	cert, key := o.files()
	var b strings.Builder
	for _, f := range []string{cert, key} {
		if i, err := os.Stat(f); err == nil {
			fmt.Fprintf(&b, "%d/%d ", i.ModTime().UnixNano(), i.Size())
		}
	}
	return b.String()
}

func (o *own) load() error {
	stamp := o.stamp()
	certFile, keyFile := o.files()
	c, err := tls.LoadX509KeyPair(certFile, keyFile)
	if errors.Is(err, fs.ErrPermission) {
		return fmt.Errorf("%w (the gateway runs as user 10001: that user must be able to read both files)", err)
	} else if err != nil {
		return err
	}
	leaf, err := x509.ParseCertificate(c.Certificate[0])
	if err != nil {
		return err
	}
	c.Leaf = leaf
	// Both kinds of names, or people would find out one by one.
	for _, name := range []string{o.console, "any-app." + o.apps} {
		if err := leaf.VerifyHostname(name); err != nil {
			return fmt.Errorf("it must be for %s and *.%s: %w", o.console, o.apps, err)
		}
	}
	if o.now().After(leaf.NotAfter) {
		return fmt.Errorf("it ended on %s", leaf.NotAfter.UTC().Format(time.DateOnly))
	}
	o.cert, o.seen = &c, stamp
	slog.Info("using your own certificate", "issuer", leaf.Issuer.String(), "until", leaf.NotAfter.UTC().Format(time.RFC3339))
	return nil
}

// certificate answers a handshake. Only for the console and names below the apps' domain: a wildcard may cover more.
func (o *own) certificate(h *tls.ClientHelloInfo) (*tls.Certificate, error) {
	name := bare(h.ServerName)
	app, below := strings.CutSuffix(name, "."+o.apps)
	if name != o.console && (!below || app == "" || strings.Contains(app, ".")) {
		return nil, errors.New("not a name of this installation")
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	if now := o.now(); now.Sub(o.looked) > lookEvery {
		o.looked = now
		if o.stamp() != o.seen {
			// Half a file, a wrong one: the certificate from before goes on until there is a good one.
			if err := o.load(); err != nil {
				slog.Error("the new certificate can't be used, the old one stays", "error", err.Error())
			}
		}
	}
	return o.cert, nil
}
