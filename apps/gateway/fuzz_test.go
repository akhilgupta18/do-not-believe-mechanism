package main

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"path"
	"strings"
	"testing"
)

// The API's inner addresses stay closed however they are written, and port 80 leads to nowhere but the same name.
// A short run with every `go test`; longer: go test -fuzz FuzzInternal -fuzztime 1m
func FuzzInternal(f *testing.F) {
	for _, s := range []string{"/metrics", "/internal/x", "//metrics", "/a/../metrics", "/METRICS/", "/%6detrics", "/internal", "/x?y=/metrics", "/tls/ask;x", "/./metrics", "/metrics\\"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, target string) {
		u, err := url.ParseRequestURI(target)
		if err != nil {
			return
		}
		// What the API's router could take it for: as written, decoded, and tidied up.
		for _, p := range []string{u.Path, path.Clean("/" + u.Path)} {
			if p = strings.ToLower(p); (p == "/metrics" || strings.HasPrefix(p, "/internal/")) && !internal(u.Path) {
				t.Fatalf("%q reaches %q", target, p)
			}
		}
	})
}

func FuzzPlain(f *testing.F) {
	f.Add("access.example.test", "/x?y=1")
	f.Add("access.example.test:80", "//evil.test/x")
	f.Add("evil.test@access.example.test", "/\\evil.test")
	f.Fuzz(func(t *testing.T, host, target string) {
		u, err := url.ParseRequestURI(target)
		if err != nil {
			return
		}
		w := httptest.NewRecorder()
		plain(w, &http.Request{Method: http.MethodGet, Host: host, URL: u, RequestURI: target, Header: http.Header{}})
		to := w.Header().Get("Location")
		if to == "" {
			return
		}
		l, err := url.Parse(to)
		if err != nil || l.Scheme != "https" || l.Host != bare(host) || l.User != nil || strings.ContainsAny(to, "\r\n") {
			t.Fatalf("%q %q leads to %q", host, target, to)
		}
	})
}
