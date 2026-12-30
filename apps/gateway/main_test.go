package main

import (
	"bufio"
	"compress/gzip"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

const console = "access.example.test"

// gateway starts the real handler with TLS in front of `api` and gives a client that connects to it under any name.
func gateway(t *testing.T, api http.HandlerFunc) (*http.Client, *httptest.Server) {
	t.Helper()
	up := httptest.NewServer(api)
	t.Cleanup(up.Close)
	u, _ := url.Parse(up.URL)
	g := httptest.NewUnstartedServer(secure(settings{console: console, upstream: u}))
	g.EnableHTTP2 = true
	g.StartTLS()
	t.Cleanup(g.Close)
	c := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }, Transport: &http.Transport{
		ForceAttemptHTTP2: true, DisableCompression: true, TLSClientConfig: &tls.Config{InsecureSkipVerify: true}, // the test server's own certificate
		DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, network, g.Listener.Addr().String())
		}}}
	return c, g
}

func get(t *testing.T, c *http.Client, url string, header ...string) (*http.Response, string) {
	t.Helper()
	req, err := http.NewRequest(http.MethodGet, url, nil)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < len(header); i += 2 {
		req.Header.Set(header[i], header[i+1])
	}
	res, err := c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	b, err := io.ReadAll(res.Body)
	if err != nil {
		t.Fatal(err)
	}
	return res, string(b)
}

func TestTheAPISeesTheRealVisitorAndNotWhatTheyClaim(t *testing.T) {
	var got http.Header
	var host, uri string
	c, _ := gateway(t, func(_ http.ResponseWriter, r *http.Request) { got, host, uri = r.Header, r.Host, r.RequestURI })
	res, _ := get(t, c, "https://wiki.apps.example.test/a%2Fb//c?x=1;y=%20&z", "X-Forwarded-For", "10.0.0.1", "X-Forwarded-Proto", "http", "X-Forwarded-Host", "evil.test", "Forwarded", "for=10.0.0.1", "X-Real-IP", "10.0.0.1")
	if res.ProtoMajor != 2 {
		t.Errorf("HTTP/%d, not 2", res.ProtoMajor)
	}
	if host != "wiki.apps.example.test" || uri != "/a%2Fb//c?x=1;y=%20&z" {
		t.Errorf("host %q, address %q", host, uri)
	}
	for k, want := range map[string]string{"X-Forwarded-For": "127.0.0.1", "X-Forwarded-Proto": "https", "X-Forwarded-Host": "wiki.apps.example.test", "Forwarded": "", "X-Real-Ip": ""} {
		if strings.Join(got.Values(k), "|") != want {
			t.Errorf("%s is %q, not %q", k, got.Values(k), want)
		}
	}
}

func TestAnAgentsTokenArrivesNextToTheAppsOwnKey(t *testing.T) {
	var got http.Header
	c, _ := gateway(t, func(_ http.ResponseWriter, r *http.Request) { got = r.Header })
	get(t, c, "https://wiki.apps.example.test/", "Authorization", "Bearer app-key", "Proxy-Authorization", "DPoP dnba_token", "DPoP", "proof")
	for k, want := range map[string]string{"Authorization": "Bearer app-key", "Proxy-Authorization": "DPoP dnba_token", "Dpop": "proof"} {
		if strings.Join(got.Values(k), "|") != want {
			t.Errorf("%s is %q, not %q", k, got.Values(k), want)
		}
	}
	get(t, c, "https://wiki.apps.example.test/")
	if _, there := got["Proxy-Authorization"]; there {
		t.Error("Proxy-Authorization was made up")
	}
}

func TestInternalAddressesAreClosedOnTheConsoleOnly(t *testing.T) {
	c, _ := gateway(t, func(w http.ResponseWriter, _ *http.Request) { fmt.Fprint(w, "api") })
	for _, p := range []string{"/metrics", "/Metrics", "//metrics", "/x/../metrics", "/%6detrics", "/metrics/", "/internal/v1/dispatch", "/internal", "/tls/ask?domain=x"} {
		if res, body := get(t, c, "https://"+console+p); res.StatusCode != http.StatusNotFound || strings.Contains(body, "api") {
			t.Errorf("%s: %d %q", p, res.StatusCode, body)
		}
	}
	for _, u := range []string{"https://" + console + "/metricsx", "https://wiki.apps.example.test/metrics"} {
		if res, body := get(t, c, u); res.StatusCode != http.StatusOK || body != "api" {
			t.Errorf("%s: %d %q", u, res.StatusCode, body)
		}
	}
}

func TestARequestForAnotherNameThanTheConnectionIsRefused(t *testing.T) {
	c, _ := gateway(t, func(w http.ResponseWriter, _ *http.Request) { fmt.Fprint(w, "api") })
	req, _ := http.NewRequest(http.MethodGet, "https://wiki.apps.example.test/", nil)
	req.Host = console
	res, err := c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != http.StatusMisdirectedRequest {
		t.Errorf("answered %d", res.StatusCode)
	}
}

func TestOnlyTheConsolesOwnScriptsAreCompressed(t *testing.T) {
	c, _ := gateway(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", r.URL.Query().Get("t"))
		fmt.Fprint(w, strings.Repeat("abc ", 500))
	})
	res, body := get(t, c, "https://"+console+"/assets/i.js?t=text/javascript", "Accept-Encoding", "gzip")
	z, err := gzip.NewReader(strings.NewReader(body))
	if err != nil || res.Header.Get("Content-Encoding") != "gzip" {
		t.Fatalf("not compressed: %v %v", err, res.Header)
	}
	if b, err := io.ReadAll(z); err != nil || string(b) != strings.Repeat("abc ", 500) {
		t.Errorf("changed on the way: %v", err)
	}
	for _, u := range []string{console + "/api/me?t=text/javascript", console + "/assets/i.json?t=application/json", "wiki.apps.example.test/assets/i.js?t=text/javascript"} {
		if res, body := get(t, c, "https://"+u, "Accept-Encoding", "gzip"); res.Header.Get("Content-Encoding") != "" || len(body) != 2000 {
			t.Errorf("%s was compressed", u)
		}
	}
	if res, body := get(t, c, "https://"+console+"/assets/i.js?t=text/javascript"); res.Header.Get("Content-Encoding") != "" || len(body) != 2000 {
		t.Error("compressed for a browser that didn't ask for it")
	}
}

func TestStreamsArriveAtOnceAndABrokenAnswerIsNotAWholeOne(t *testing.T) {
	next := make(chan struct{})
	c, _ := gateway(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/broken" {
			w.Header().Set("Content-Length", "100")
			fmt.Fprint(w, "part")
			w.(http.Flusher).Flush()
			panic(http.ErrAbortHandler)
		}
		fmt.Fprint(w, "one\n")
		w.(http.Flusher).Flush()
		<-next
		fmt.Fprint(w, "two\n")
	})
	res, err := c.Get("https://wiki.apps.example.test/events")
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	lines := bufio.NewReader(res.Body)
	if l, _ := lines.ReadString('\n'); l != "one\n" { // would wait for ever if it were held back
		t.Errorf("first line %q", l)
	}
	close(next)
	if l, _ := lines.ReadString('\n'); l != "two\n" {
		t.Errorf("second line %q", l)
	}
	res, err = c.Get("https://wiki.apps.example.test/broken")
	if err == nil {
		defer res.Body.Close()
		_, err = io.ReadAll(res.Body)
	}
	if err == nil {
		t.Error("an answer that was cut off looks complete")
	}
}

func TestWebSocketsPass(t *testing.T) {
	_, g := gateway(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Upgrade") != "websocket" {
			t.Errorf("no upgrade: %v", r.Header)
		}
		conn, rw, err := w.(http.Hijacker).Hijack()
		if err != nil {
			t.Error(err)
			return
		}
		defer conn.Close()
		fmt.Fprint(conn, "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n")
		b := make([]byte, 4)
		_, _ = io.ReadFull(rw, b)
		_, _ = conn.Write(b)
	})
	conn, err := tls.Dial("tcp", g.Listener.Addr().String(), &tls.Config{InsecureSkipVerify: true, ServerName: "wiki.apps.example.test", NextProtos: []string{"http/1.1"}})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	fmt.Fprint(conn, "GET /live HTTP/1.1\r\nHost: wiki.apps.example.test\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n")
	r := bufio.NewReader(conn)
	res, err := http.ReadResponse(r, nil)
	if err != nil || res.StatusCode != http.StatusSwitchingProtocols {
		t.Fatalf("%v %v", res, err)
	}
	fmt.Fprint(conn, "ping")
	b := make([]byte, 4)
	if _, err := io.ReadFull(r, b); err != nil || string(b) != "ping" {
		t.Errorf("%q %v", b, err)
	}
}

func TestWhenTheAPIIsAwayPeopleGetAShortAnswerWithoutDetails(t *testing.T) {
	u, _ := url.Parse("http://127.0.0.1:1")
	g := httptest.NewTLSServer(secure(settings{console: console, upstream: u}))
	defer g.Close()
	c := g.Client()
	c.Transport.(*http.Transport).TLSClientConfig.InsecureSkipVerify = true
	c.Transport.(*http.Transport).DialContext = func(ctx context.Context, n, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, n, g.Listener.Addr().String())
	}
	if res, body := get(t, c, "https://"+console+"/"); res.StatusCode != http.StatusBadGateway || strings.Contains(body, "127.0.0.1") {
		t.Errorf("%d %q", res.StatusCode, body)
	}
}

func TestCertificatesOnlyForNamesTheAPIKnows(t *testing.T) {
	var asked atomic.Int32
	status := http.StatusForbidden
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		asked.Add(1)
		if r.URL.Path != "/tls/ask" || r.Header.Get("X-Forwarded-For") != "" {
			t.Errorf("asked %s %v", r.URL, r.Header)
		}
		if r.URL.Query().Get("domain") == console {
			w.WriteHeader(http.StatusOK)
			return
		}
		w.WriteHeader(status)
	}))
	defer api.Close()
	u, _ := url.Parse(api.URL)
	a := newAsker(settings{console: console, apps: "apps.example.test", upstream: u})
	ctx := context.Background()
	if err := a.allowed(ctx, "Access.Example.test."); err != nil {
		t.Errorf("the console: %v", err)
	}
	for range 5 {
		if err := a.allowed(ctx, "nothing.apps.example.test"); !errors.Is(err, errRefused) {
			t.Errorf("an unknown app: %v", err)
		}
	}
	if n := asked.Load(); n != 2 {
		t.Errorf("asked %d times: a no is remembered for a moment", n)
	}
	for _, bad := range []string{"other.test", "a.b.apps.example.test", "apps.example.test", "xapps.example.test", "", "localhost", "10.0.0.1", "a b.test", "x.test&domain=" + console, "../metrics", strings.Repeat("a.", 200) + "test"} {
		if a.allowed(ctx, bad) == nil {
			t.Errorf("%q was allowed", bad)
		}
	}
	if n := asked.Load(); n != 2 {
		t.Errorf("asked %d times, also for names that can't be ours", n)
	}
	status = http.StatusInternalServerError
	if err := a.allowed(ctx, "new.apps.example.test"); err == nil || errors.Is(err, errRefused) {
		t.Errorf("an API in trouble must not count as a lasting no: %v", err)
	}
	api.Close()
	if a.allowed(ctx, console) == nil {
		t.Error("allowed without asking")
	}
}

func TestPort80OnlyLeadsToHTTPS(t *testing.T) {
	for _, x := range []struct {
		method, host, uri, to string
		status                int
	}{
		{"GET", console, "/a?b=1", "https://" + console + "/a?b=1", 301},
		{"HEAD", console + ":80", "/", "https://" + console + "/", 301},
		{"POST", console + ":80", "/", "", 403},
		{"GET", console, "//evil.test/x", "https://" + console + "/evil.test/x", 301},
		{"GET", "evil.test\"><script>", "/", "", 400},
		{"GET", "203.0.113.7", "/", "", 400},
	} {
		r := httptest.NewRequest(x.method, "/", nil)
		r.Host = x.host
		r.URL, _ = url.ParseRequestURI(x.uri)
		w := httptest.NewRecorder()
		plain(w, r)
		if w.Code != x.status || w.Header().Get("Location") != x.to {
			t.Errorf("%s %s%s: %d %q", x.method, x.host, x.uri, w.Code, w.Header().Get("Location"))
		}
	}
}

func TestAPasswordOverHTTPIsRefusedNotSentOn(t *testing.T) {
	for _, h := range []string{"Authorization", "Proxy-Authorization"} {
		r := httptest.NewRequest("GET", "/api/users", nil)
		r.Host = console
		r.Header.Set(h, "Bearer x")
		w := httptest.NewRecorder()
		plain(w, r)
		if w.Code != 403 || w.Header().Get("Location") != "" || !strings.Contains(w.Body.String(), "https://"+console) {
			t.Errorf("%s: %d %q", h, w.Code, w.Body.String())
		}
	}
}

func TestWrongSettingsStopTheStart(t *testing.T) {
	for _, x := range []struct {
		console, api, acme string
		ok                 bool
	}{
		{console, "http://api:8080", "", true}, {console, "http://api:8080", "https://ca.example.test/dir", true},
		{"", "http://api:8080", "", false}, {"https://" + console, "http://api:8080", "", false}, {console, "api:8080", "", false}, {console, "", "", false}, {console, "http://api:8080", "http://ca.example.test", false},
	} {
		t.Setenv("CONSOLE_HOST", x.console)
		t.Setenv("UPSTREAM_URL", x.api)
		t.Setenv("APPS_DOMAIN", "apps.example.test")
		t.Setenv("ACME_DIRECTORY", x.acme)
		if _, _, err := read(); (err == nil) != x.ok {
			t.Errorf("%+v: %v", x, err)
		}
	}
}

func TestACertificateThatCantBeHadIsNotAskedForAllTheTime(t *testing.T) {
	clock := time.Unix(0, 0)
	tries := 0
	answer := errors.New("the authority can't reach us")
	get := certificates(func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
		tries++
		if answer != nil {
			return nil, answer
		}
		return &tls.Certificate{}, nil
	}, func() time.Time { return clock })
	visit := func() error { _, err := get(&tls.ClientHelloInfo{ServerName: console}); return err }
	for m := 0; m < 60; m++ { // a visit every minute, for an hour
		if visit() == nil {
			t.Fatal("a certificate from nowhere")
		}
		clock = clock.Add(time.Minute)
	}
	if tries > 4 {
		t.Errorf("%d attempts in an hour: the authority locks the name after five failures", tries)
	}
	before := tries
	_, _ = get(&tls.ClientHelloInfo{ServerName: console, SupportedProtos: []string{"acme-tls/1"}})
	if tries != before+1 {
		t.Error("the authority's own check was held back")
	}
	clock = clock.Add(time.Hour)
	answer = nil
	if err := visit(); err != nil {
		t.Errorf("not tried again: %v", err)
	}
	for _, e := range []error{errRefused, fmt.Errorf("%w: starting", errNotAsked)} { // no attempt was made: nothing to wait for
		answer = e
		before = tries
		_, _ = visit(), visit()
		if tries != before+2 {
			t.Errorf("%v: held back", e)
		}
	}
}

func TestAnRSACertificateThatCantBeHadClosesNothingElse(t *testing.T) {
	old := &tls.ClientHelloInfo{ServerName: console, SignatureSchemes: []tls.SignatureScheme{tls.PSSWithSHA256}, CipherSuites: []uint16{tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256}}
	current := &tls.ClientHelloInfo{ServerName: console, SignatureSchemes: []tls.SignatureScheme{tls.ECDSAWithP256AndSHA256, tls.PSSWithSHA256}, SupportedCurves: []tls.CurveID{tls.X25519, tls.CurveP256}, CipherSuites: []uint16{tls.TLS_AES_128_GCM_SHA256, tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256}}
	tries := 0
	get := certificates(func(h *tls.ClientHelloInfo) (*tls.Certificate, error) {
		if modern(h) {
			return &tls.Certificate{}, nil
		}
		tries++
		return nil, errors.New("the authority refuses RSA")
	}, func() time.Time { return time.Unix(0, 0) })
	for i := 0; i < 3; i++ {
		if _, err := get(old); err == nil {
			t.Fatal("a certificate from nowhere")
		}
		if _, err := get(current); err != nil {
			t.Fatalf("closed to everybody: %v", err)
		}
	}
	if tries != 1 {
		t.Errorf("asked %d times for the RSA certificate", tries)
	}
	// Whoever only adds the authority's protocol to others is a visitor like any other: the pause holds.
	mixed := *old
	mixed.SupportedProtos = []string{"acme-tls/1", "h2"}
	if _, err := get(&mixed); err == nil || tries != 1 {
		t.Errorf("a way around the pause: %d attempts", tries)
	}
}

func TestEachRequestGoesToThePartThatAnswersIt(t *testing.T) {
	part := func(name string) *url.URL {
		up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, name) }))
		t.Cleanup(up.Close)
		u, _ := url.Parse(up.URL)
		return u
	}
	api, traffic := part("api"), part("traffic")
	for _, x := range []struct {
		split      bool
		host, path string
		want       string
	}{
		{true, console, "/", "api"}, {true, console, "/api/users", "api"}, {true, console, "/api/portal/apps", "api"}, {true, console, "/api/tunnels", "api"}, {true, console, "/api/portal/console/x", "api"},
		{true, console, "/connector/v1/stream", "traffic"}, {true, console, "/api/tunnel/connect", "traffic"}, {true, console, "/api/portal/console", "traffic"},
		{true, "wiki.apps.example.test", "/", "traffic"}, {true, "wiki.apps.example.test", "/api/users", "traffic"},
		{false, "wiki.apps.example.test", "/", "api"}, {false, console, "/connector/v1/stream", "api"},
	} {
		s := settings{console: console, apps: "apps.example.test", upstream: api}
		if x.split {
			s.traffic = traffic
		}
		w := httptest.NewRecorder()
		r := httptest.NewRequest(http.MethodGet, "https://"+x.host+x.path, nil)
		r.TLS.ServerName = x.host
		secure(s).ServeHTTP(w, r)
		if got := w.Body.String(); got != x.want {
			t.Errorf("%s%s (split %v): went to %q, want %q", x.host, x.path, x.split, got, x.want)
		}
	}
}

func TestSHA1IsNoReasonForTheECDSACertificate(t *testing.T) {
	var seen []tls.SignatureScheme
	get := certificates(func(h *tls.ClientHelloInfo) (*tls.Certificate, error) {
		seen = h.SignatureSchemes
		if modern(h) {
			return nil, errors.New("the ECDSA one")
		}
		return &tls.Certificate{}, nil
	}, func() time.Time { return time.Unix(0, 0) })
	suites := []uint16{tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256, tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256}
	// SHA-1 is all it can do with ECDSA: it gets the RSA certificate.
	for _, schemes := range [][]tls.SignatureScheme{{tls.ECDSAWithSHA1}, {tls.ECDSAWithSHA1, tls.PSSWithSHA256}} {
		h := &tls.ClientHelloInfo{ServerName: console, SignatureSchemes: schemes, CipherSuites: suites}
		if _, err := get(h); err != nil {
			t.Errorf("%v: %v", schemes, err)
		}
		if seen == nil || slices.Contains(seen, tls.ECDSAWithSHA1) { // nil would mean "anything goes" to autocert
			t.Errorf("%v: passed on as %v", schemes, seen)
		}
		if h.SignatureSchemes[0] != tls.ECDSAWithSHA1 {
			t.Error("the visitor's own list was changed")
		}
	}
	// It also knows something newer: the ECDSA one, for which SHA-1 is not offered.
	if _, err := get(&tls.ClientHelloInfo{ServerName: console, SignatureSchemes: []tls.SignatureScheme{tls.ECDSAWithSHA1, tls.ECDSAWithP256AndSHA256}, CipherSuites: suites}); err == nil || slices.Contains(seen, tls.ECDSAWithSHA1) {
		t.Errorf("%v, passed on as %v", err, seen)
	}
}
