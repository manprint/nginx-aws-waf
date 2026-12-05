package lists

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestLST4_NormalizeFeeds(t *testing.T) {
	plain := "# c\n; c\n\n1.2.3.4\n1.2.3.4/32\n1.2.3.5/24 x\n10.1.2.3\n100.64.1.1\n172.16.5.5/16\n203.0.113.7\n" +
		"0.0.0.0/0\n8.0.0.0/4\n01.2.3.4\nfe80::1%eth0\n2001:db8::1\n2001:4860::/32\n::ffff:8.8.8.8\n2a00::/12\nfc00::1\n"
	spamhaus := `{"cidr":"23.0.0.0/24","sblid":"x"}` + "\n" + `{"cidr":"10.0.0.0/8"}` + "\n{\"type\":\"metadata\"}\n[1,2]\n{bad\n"
	dshield := "9.9.9.0\t9.9.9.255\t24\textra\n5.6.7.8\tshort\nx.y\tz\t24\n"
	var got []string
	for _, p := range Normalize([]byte(plain), []byte(spamhaus), []byte(dshield)) {
		got = append(got, p.String())
	}
	want := "1.2.3.0/24 1.2.3.4/32 9.9.9.0/24 23.0.0.0/24 2001:4860::/32"
	if strings.Join(got, " ") != want {
		t.Fatalf("got  %v\nwant %s", got, want)
	}
}

func TestLST5_WriteList(t *testing.T) {
	p := filepath.Join(t.TempDir(), "l.txt")
	nets := Normalize([]byte("5.6.7.8\n2001:4860::/32\n1.2.3.0/24\n"))
	if err := WriteList(p, "L (approx)", nets, time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(p)
	want := "# L (approx) - generato 2026-01-02T03:04Z - 3 voci\n1.2.3.0/24\n5.6.7.8\n2001:4860::/32\n"
	if string(b) != want {
		t.Fatalf("got %q", b)
	}
	if _, err := entries(p, true); err != nil {
		t.Fatal(err)
	}
}

func TestLST6_HTTPFetcher(t *testing.T) {
	var flaky atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/a":
			_, _ = w.Write([]byte("8.8.8.8\n1.1.1.0/24\n"))
		case "/flaky": // fails once, then works: the retry must recover it
			if flaky.Add(1) == 1 {
				http.Error(w, "busy", http.StatusServiceUnavailable)
				return
			}
			_, _ = w.Write([]byte("9.9.9.9\n"))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	oldFeeds, oldDelay := Feeds, retryDelay
	defer func() { Feeds, retryDelay = oldFeeds, oldDelay }()
	retryDelay = 0
	Feeds = []feed{
		{"A.txt", "A", []string{srv.URL + "/a", srv.URL + "/missing", srv.URL + "/flaky"}},
		{"B.txt", "B", []string{srv.URL + "/missing"}},
	}
	out := t.TempDir()
	var log bytes.Buffer
	if err := HTTPFetcher(&log)(out); err != nil {
		t.Fatal(err)
	}
	a, err := entries(filepath.Join(out, "A.txt"), true)
	if err != nil || strings.Join(a, " ") != "1.1.1.0/24 8.8.8.8 9.9.9.9" {
		t.Errorf("A.txt = %v (%v)", a, err)
	}
	if b, err := entries(filepath.Join(out, "B.txt"), true); err != nil || len(b) != 0 {
		t.Errorf("B.txt = %v (%v), want empty", b, err)
	}
	if _, err := os.Stat(filepath.Join(out, ddosList)); err != nil {
		t.Error(err)
	}
	l := log.String()
	if strings.Count(l, "WARN  download fallito") != 2 || !strings.Contains(l, "HTTP 404") || strings.Contains(l, "/flaky") {
		t.Errorf("log:\n%s", l)
	}
}

func TestLST7_FetchKeepsFailedLists(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/a" {
			_, _ = w.Write([]byte("8.8.8.8\n"))
			return
		}
		http.NotFound(w, r)
	}))
	defer srv.Close()
	oldFeeds, oldDelay := Feeds, retryDelay
	defer func() { Feeds, retryDelay = oldFeeds, oldDelay }()
	retryDelay = 0
	Feeds = []feed{
		{"A.txt", "A", []string{srv.URL + "/a"}},
		{"B.txt", "B", []string{srv.URL + "/a", srv.URL + "/missing"}},
	}
	out := t.TempDir()
	if err := os.WriteFile(filepath.Join(out, "B.txt"), []byte("# repo\n1.2.3.4\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	var log bytes.Buffer
	failed, err := Fetch(&log, out)
	if err != nil || failed != 1 {
		t.Fatalf("failed=%d err=%v", failed, err)
	}
	if a, _ := entries(filepath.Join(out, "A.txt"), true); strings.Join(a, " ") != "8.8.8.8" {
		t.Errorf("A.txt = %v", a)
	}
	if b, _ := os.ReadFile(filepath.Join(out, "B.txt")); string(b) != "# repo\n1.2.3.4\n" {
		t.Errorf("B.txt overwritten: %q", b)
	}
	if !strings.Contains(log.String(), "B.txt") || !strings.Contains(log.String(), "non aggiornata") {
		t.Errorf("log:\n%s", log.String())
	}
}
