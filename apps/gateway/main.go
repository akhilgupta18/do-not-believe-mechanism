// The gateway of the single-server installation: the only part that faces the internet.
//
//	browser ── HTTPS ──> gateway ── http ──> the API
//
// It ends TLS, gets a certificate from Let's Encrypt the first time a name is visited, and passes requests on. Before it asks for a
// certificate, the API must say that the name is the console or a published app, so nobody can make it request others. A certificate
// of the operator's own in /certs takes the place of Let's Encrypt (own.go).
//
// On purpose there is little here: Go's own HTTP server, reverse proxy and ACME client (golang.org/x/crypto), and nothing else in the
// image. No admin port, no plugins, no configuration language.
package main

import (
	"compress/gzip"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log"
	"log/slog"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"os/signal"
	"path"
	"regexp"
	"slices"
	"strings"
	"sync"
	"syscall"
	"time"

	"golang.org/x/crypto/acme"
	"golang.org/x/crypto/acme/autocert"
)

type settings struct {
	console  string   // the console's name
	apps     string   // every app is <name>.apps
	upstream *url.URL // the API
	traffic  *url.URL // the part of DNB that carries the bytes of apps (nil: the API does that too)
}

// carries says which requests go to the traffic part: the apps' names, connectors, tunnels, and the terminal in the browser. The same
// list as in apps/api/src/services/parts.ts, which refuses what comes to the wrong one.
func (s settings) carries(host, p string) bool {
	return s.traffic != nil && (host != s.console || strings.HasPrefix(p, "/connector/") || strings.HasPrefix(p, "/api/tunnel/") || p == "/api/portal/console")
}

var hostName = regexp.MustCompile(`^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9-]{2,63}$`)

// bare is a host as people compare it: lower case, without a port and the final dot.
func bare(host string) string {
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	return strings.ToLower(strings.TrimSuffix(host, "."))
}

// asker remembers a "no" for a moment: scanners that try many names must not cost the API a question each time.
type asker struct {
	settings
	client *http.Client
	mu     sync.Mutex
	no     map[string]time.Time
}

const (
	rememberNo = 10 * time.Second
	maxNo      = 10_000
)

func newAsker(s settings) *asker {
	return &asker{settings: s, client: &http.Client{Timeout: 5 * time.Second}, no: map[string]time.Time{}}
}

// allowed is autocert's HostPolicy: nil means that a certificate may be requested for this name.
func (a *asker) allowed(ctx context.Context, host string) error {
	host = bare(host)
	if len(host) > 253 || !hostName.MatchString(host) {
		return errors.New("not a host name")
	}
	// Most names that scanners try have nothing to do with us: no question needed.
	if name, ok := strings.CutSuffix(host, "."+a.apps); host != a.console && (!ok || strings.Contains(name, ".")) {
		return errRefused
	}
	a.mu.Lock()
	until, known := a.no[host]
	a.mu.Unlock()
	if known && time.Now().Before(until) {
		return errRefused
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, a.upstream.JoinPath("/tls/ask").String()+"?domain="+url.QueryEscape(host), nil)
	if err != nil {
		return err
	}
	res, err := a.client.Do(req)
	if err != nil {
		return fmt.Errorf("%w: %w", errNotAsked, err)
	}
	defer res.Body.Close()
	if res.StatusCode == http.StatusOK {
		return nil
	}
	if res.StatusCode != http.StatusForbidden {
		return fmt.Errorf("%w: it answered %d", errNotAsked, res.StatusCode)
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if len(a.no) >= maxNo {
		clear(a.no)
	}
	a.no[host] = time.Now().Add(rememberNo)
	return errRefused
}

var (
	errRefused  = errors.New("not a name of this installation")
	errNotAsked = errors.New("the API can't be asked")
)

type hello = tls.ClientHelloInfo

// trouble is a name whose certificate could not be had.
type trouble struct {
	err   error
	times int
	until time.Time // not tried again before
}

// certificates wraps autocert. A certificate that can't be had is said in the log, and tried again after a minute, then every
// half hour: Let's Encrypt refuses a name for an hour after five failed attempts, which would only make it take longer once the
// cause (usually DNS, or a closed port) is gone. A restart tries at once.
func certificates(get func(*hello) (*tls.Certificate, error), now func() time.Time) func(*hello) (*tls.Certificate, error) {
	var mu sync.Mutex
	failed := map[string]*trouble{}
	return func(h *hello) (*tls.Certificate, error) {
		host := bare(h.ServerName)
		if len(h.SupportedProtos) == 1 && h.SupportedProtos[0] == acme.ALPNProto { // the authority itself, checking that the name is ours (it asks for nothing else)
			return get(h)
		}
		// Each name has two certificates: one for every current program, and an RSA one for old ones. A stranger who asks for the
		// second must not close the name to everybody when that one can't be had.
		h = withoutSHA1(h)
		key := host
		if !modern(h) {
			key += " (RSA)"
		}
		mu.Lock()
		t := failed[key]
		mu.Unlock()
		if t != nil && now().Before(t.until) {
			return nil, t.err
		}
		cert, err := get(h)
		mu.Lock()
		defer mu.Unlock()
		if err == nil {
			delete(failed, key)
			return cert, nil
		}
		// Refused names cost nothing, and an API that is starting is no reason to wait.
		if errors.Is(err, errRefused) || errors.Is(err, errNotAsked) || !hostName.MatchString(host) {
			return nil, err
		}
		if failed[key] != t { // another visitor's handshake waited for the same attempt, and counted it
			return nil, err
		}
		next := &trouble{err: err, times: 1, until: now().Add(time.Minute)}
		if t != nil {
			next.times = t.times + 1
			next.until = now().Add(30 * time.Minute)
		}
		if len(failed) > 1000 {
			clear(failed)
		}
		failed[key] = next
		slog.Error("no certificate", "host", key, "error", err.Error(), "attempt", next.times, "next", next.until.UTC().Format(time.RFC3339))
		return nil, err
	}
}

// withoutSHA1 takes ECDSA with SHA-1 out of what a program offers. autocert would count it as a reason for the ECDSA certificate; without
// it, a program that can do nothing newer there gets the RSA one.
func withoutSHA1(h *hello) *hello {
	if !slices.Contains(h.SignatureSchemes, tls.ECDSAWithSHA1) {
		return h
	}
	c := *h
	c.SignatureSchemes = slices.DeleteFunc(slices.Clone(h.SignatureSchemes), func(s tls.SignatureScheme) bool { return s == tls.ECDSAWithSHA1 })
	return &c
}

// modern says whether a program can use the ECDSA certificate, as autocert decides it after withoutSHA1.
func modern(h *hello) bool {
	if h.SignatureSchemes != nil && !slices.ContainsFunc(h.SignatureSchemes, func(s tls.SignatureScheme) bool {
		return s == tls.ECDSAWithP256AndSHA256 || s == tls.ECDSAWithP384AndSHA384 || s == tls.ECDSAWithP521AndSHA512
	}) {
		return false
	}
	if h.SupportedCurves != nil && !slices.Contains(h.SupportedCurves, tls.CurveP256) {
		return false
	}
	return slices.ContainsFunc(h.CipherSuites, func(c uint16) bool {
		return strings.HasPrefix(tls.CipherSuiteName(c), "TLS_ECDHE_ECDSA_")
	})
}

// internal are the addresses of the API that nobody outside may reach. The API refuses them, too.
func internal(p string) bool {
	p = strings.ToLower(path.Clean("/" + p))
	return p == "/metrics" || p == "/tls/ask" || p == "/internal" || strings.HasPrefix(p, "/internal/")
}

// secure is what people reach on port 443.
func secure(s settings) http.Handler {
	proxy := &httputil.ReverseProxy{
		Rewrite: func(r *httputil.ProxyRequest) {
			if s.carries(bare(r.In.Host), r.In.URL.Path) {
				r.SetURL(s.traffic)
			} else {
				r.SetURL(s.upstream)
			}
			r.Out.Host = r.In.Host
			r.Out.URL.RawQuery = r.In.URL.RawQuery // as it came, also what Go can't read: apps have their own ideas
			// Whatever the browser claims about the way so far is gone (Rewrite drops Forwarded and X-Forwarded-*): the API trusts us.
			r.Out.Header.Del("X-Real-Ip")
			r.SetXForwarded()
			// Go drops this one as meant for a proxy. We are that proxy: an agent puts its token here when the app needs Authorization
			// for itself. The API reads it and never passes it on to the app.
			if v := r.In.Header.Values("Proxy-Authorization"); len(v) > 0 {
				r.Out.Header["Proxy-Authorization"] = v
			}
		},
		// Every byte at once: event streams, long downloads.
		FlushInterval: -1,
		Transport: &http.Transport{
			DialContext:           (&net.Dialer{Timeout: 5 * time.Second, KeepAlive: 30 * time.Second}).DialContext,
			MaxIdleConnsPerHost:   128,
			IdleConnTimeout:       60 * time.Second,
			ExpectContinueTimeout: time.Second,
			DisableCompression:    true, // answers go through as they are
		},
		ModifyResponse: func(res *http.Response) error { return smaller(res, s.console) },
		ErrorLog:       log.New(io.Discard, "", 0),
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
			if r.Context().Err() != nil { // the visitor left
				w.WriteHeader(http.StatusBadGateway)
				return
			}
			slog.Error("the API can't be reached", "error", err.Error())
			w.Header().Set("Retry-After", "5")
			http.Error(w, "Do Not Believe is not available right now. Try again in a moment.", http.StatusBadGateway)
		},
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// One connection, one name: the certificate was for the name of the handshake.
		if host := bare(r.Host); r.TLS == nil || host != bare(r.TLS.ServerName) {
			http.Error(w, "This connection is for another address.", http.StatusMisdirectedRequest)
			return
		} else if host == s.console && internal(r.URL.Path) { // on the console only: an app may have such pages of its own
			http.NotFound(w, r)
			return
		}
		proxy.ServeHTTP(w, r)
	})
}

// smaller compresses the console's own scripts and styles. Nothing else: secrets and what a visitor sends must never be compressed
// together, and apps compress their pages themselves.
func smaller(res *http.Response, console string) error {
	r := res.Request
	kind, _, _ := strings.Cut(res.Header.Get("Content-Type"), ";")
	if bare(r.Host) != console || r.Method != http.MethodGet || res.StatusCode != http.StatusOK || res.Header.Get("Content-Encoding") != "" ||
		!strings.HasPrefix(r.URL.Path, "/assets/") || (kind != "text/css" && !strings.HasSuffix(kind, "/javascript")) {
		return nil
	}
	res.Header.Add("Vary", "Accept-Encoding")
	if !strings.Contains(r.Header.Get("Accept-Encoding"), "gzip") {
		return nil
	}
	body := res.Body
	out, in := io.Pipe()
	go func() {
		defer body.Close()
		z := gzip.NewWriter(in)
		_, err := io.Copy(z, body)
		if err == nil {
			err = z.Close()
		}
		in.CloseWithError(err)
	}()
	res.Body = out
	res.ContentLength = -1
	res.Header.Del("Content-Length")
	res.Header.Del("Accept-Ranges")
	res.Header.Set("Content-Encoding", "gzip")
	return nil
}

// plain is port 80: only the way to https.
func plain(w http.ResponseWriter, r *http.Request) {
	host := bare(r.Host)
	if !hostName.MatchString(host) {
		http.Error(w, "Bad Request", http.StatusBadRequest)
		return
	}
	// Only for people who typed the address. A program that sends a password or a token here has it on the wire already: sent on
	// quietly, it would do so every time, and nobody would notice.
	if (r.Method != http.MethodGet && r.Method != http.MethodHead) || r.Header.Get("Authorization") != "" || r.Header.Get("Proxy-Authorization") != "" {
		w.Header().Set("Connection", "close")
		http.Error(w, "Use https://"+host+": nothing is taken without encryption. A password or token that was sent here should be replaced.", http.StatusForbidden)
		return
	}
	w.Header().Set("Location", "https://"+host+"/"+strings.TrimLeft(r.URL.RequestURI(), "/"))
	w.WriteHeader(http.StatusMovedPermanently)
}

// quiet drops what scanners cause all day (handshakes that lead nowhere) from the server's own messages.
type quiet struct{}

func (quiet) Write(b []byte) (int, error) {
	if line := strings.TrimSpace(string(b)); !strings.Contains(line, "TLS handshake error") {
		slog.Warn(line)
	}
	return len(b), nil
}

func server(addr string, h http.Handler) *http.Server {
	return &http.Server{
		Addr: addr, Handler: h, ErrorLog: log.New(quiet{}, "", 0),
		// Also the limit of a handshake: getting a new certificate takes a few seconds. No limit for bodies: uploads and streams
		// may take long, and the API has limits of its own.
		ReadHeaderTimeout: 30 * time.Second, IdleTimeout: 2 * time.Minute, MaxHeaderBytes: 64 << 10,
	}
}

func read() (settings, *autocert.Manager, error) {
	console := bare(os.Getenv("CONSOLE_HOST"))
	if !hostName.MatchString(console) {
		return settings{}, nil, errors.New("CONSOLE_HOST must be the console's name, such as access.example.com")
	}
	apps := bare(os.Getenv("APPS_DOMAIN"))
	if !hostName.MatchString(apps) {
		return settings{}, nil, errors.New("APPS_DOMAIN must be the apps' domain, such as apps.example.com")
	}
	api, err := url.Parse(os.Getenv("UPSTREAM_URL"))
	if err != nil || api.Scheme != "http" || api.Host == "" {
		return settings{}, nil, errors.New("UPSTREAM_URL must be the API's address, such as http://api:8080")
	}
	var traffic *url.URL
	if v := os.Getenv("TRAFFIC_URL"); v != "" {
		if traffic, err = url.Parse(v); err != nil || traffic.Scheme != "http" || traffic.Host == "" {
			return settings{}, nil, errors.New("TRAFFIC_URL must be the address of the traffic part, such as http://traffic:8080 (empty: the API does it)")
		}
	}
	directory := os.Getenv("ACME_DIRECTORY")
	if directory == "" {
		directory = acme.LetsEncryptURL
	} else if u, err := url.Parse(directory); err != nil || u.Scheme != "https" {
		return settings{}, nil, errors.New("ACME_DIRECTORY must be an https address (empty: Let's Encrypt)")
	}
	s := settings{console: console, apps: apps, upstream: api, traffic: traffic}
	return s, &autocert.Manager{
		Prompt: autocert.AcceptTOS, Email: os.Getenv("ACME_EMAIL"), Cache: autocert.DirCache("/data"), HostPolicy: newAsker(s).allowed,
		Client: &acme.Client{DirectoryURL: directory, UserAgent: "dnb-gateway"},
	}, nil
}

func main() {
	slog.SetDefault(slog.New(slog.NewJSONHandler(os.Stdout, nil)))
	s, manager, err := read()
	if err != nil {
		slog.Error(err.Error())
		os.Exit(2)
	}
	mine, err := openOwn(s, "/certs", time.Now)
	if err != nil {
		slog.Error(err.Error())
		os.Exit(2)
	}
	if len(os.Args) > 1 && os.Args[1] == "check" {
		slog.Info("the settings are valid")
		return
	}
	https := server(":443", secure(s))
	web := server(":80", http.HandlerFunc(plain))
	if mine != nil { // nobody else is asked
		// nosemgrep: missing-ssl-minversion -- set for both ways below: MinVersion = TLS 1.2
		https.TLSConfig = &tls.Config{NextProtos: []string{"h2", "http/1.1"}, GetCertificate: mine.certificate}
	} else {
		https.TLSConfig = manager.TLSConfig() // HTTP/2, HTTP/1.1 and the certificate check of Let's Encrypt
		https.TLSConfig.GetCertificate = certificates(manager.GetCertificate, time.Now)
		web.Handler = manager.HTTPHandler(http.HandlerFunc(plain))
	}
	https.TLSConfig.MinVersion = tls.VersionTLS12

	failed := make(chan error, 2)
	go func() { failed <- https.ListenAndServeTLS("", "") }()
	go func() { failed <- web.ListenAndServe() }()
	stop, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	slog.Info("the gateway is running", "console", s.console, "upstream", s.upstream.String())
	select {
	case err := <-failed:
		slog.Error("stopped", "error", err.Error())
		os.Exit(1)
	case <-stop.Done():
		end, done := context.WithTimeout(context.Background(), 8*time.Second)
		defer done()
		_ = web.Shutdown(end)
		_ = https.Shutdown(end)
	}
}
