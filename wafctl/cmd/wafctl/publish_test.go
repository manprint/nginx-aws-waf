package main

import (
	"bufio"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

type fakeCH struct {
	mu     sync.Mutex
	status int
	posts  []string // request bodies
	query  string
	user   string
}

func (f *fakeCH) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	b, _ := io.ReadAll(r.Body)
	f.mu.Lock()
	defer f.mu.Unlock()
	f.posts = append(f.posts, string(b))
	f.query = r.URL.Query().Get("query")
	f.user, _, _ = r.BasicAuth()
	if f.status != 0 {
		http.Error(w, "boom", f.status)
	}
}

func (f *fakeCH) count() int { f.mu.Lock(); defer f.mu.Unlock(); return len(f.posts) }

func publishEnv(t *testing.T, rev string) (*fakeCH, string, string) {
	t.Helper()
	home, err := filepath.Abs("../../..")
	if err != nil {
		t.Fatal(err)
	}
	data := t.TempDir()
	f := &fakeCH{}
	srv := httptest.NewServer(f)
	t.Cleanup(srv.Close)
	t.Setenv("WAF_HOME", home)
	t.Setenv("WAF_DATA_DIR", data)
	t.Setenv("WAF_CH_URL", srv.URL+"/")
	t.Setenv("WAF_CH_INGEST_PASSWORD", "x")
	writeMeta(t, data, rev)
	return f, data, "../../internal/render/testdata/config"
}

func writeMeta(t *testing.T, data, rev string) {
	t.Helper()
	d := filepath.Join(data, "runtime", "current")
	if err := os.MkdirAll(d, 0o755); err != nil {
		t.Fatal(err)
	}
	m := `{"node_id":"n1","config_rev":"` + rev + `","sites":["demo","tuned"]}`
	if err := os.WriteFile(filepath.Join(d, "meta.json"), []byte(m), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestPUB3_PublishOnceThenSkip(t *testing.T) {
	f, data, cfg := publishEnv(t, "rev1")
	if rc := cmdPublish([]string{"--config", cfg}); rc != 0 || f.count() != 1 {
		t.Fatalf("rc=%d posts=%d", rc, f.count())
	}
	if f.query != "INSERT INTO waf.site_rules FORMAT JSONEachRow" || f.user != "waf_ingest" {
		t.Errorf("query=%q user=%q", f.query, f.user)
	}
	sites := map[string]int{}
	sc := bufio.NewScanner(strings.NewReader(f.posts[0]))
	for sc.Scan() {
		var r struct {
			NodeID    string `json:"node_id"`
			SiteID    string `json:"site_id"`
			ConfigRev string `json:"config_rev"`
			Kind      string `json:"kind"`
		}
		if err := json.Unmarshal(sc.Bytes(), &r); err != nil {
			t.Fatalf("row %q: %v", sc.Text(), err)
		}
		if r.NodeID != "n1" || r.ConfigRev != "rev1" || r.Kind == "" {
			t.Fatalf("row %+v", r)
		}
		sites[r.SiteID]++
	}
	if sites["demo"] == 0 || sites["tuned"] == 0 || len(sites) != 2 {
		t.Errorf("rows per site = %v", sites)
	}
	if b, _ := os.ReadFile(filepath.Join(data, "state", "published.rev")); string(b) != "rev1" {
		t.Errorf("published.rev = %q", b)
	}
	if rc := cmdPublish([]string{"--config", cfg}); rc != 0 || f.count() != 1 {
		t.Errorf("same rev: rc=%d posts=%d, want no POST", rc, f.count())
	}
	if rc := cmdPublish([]string{"--config", cfg, "--force"}); rc != 0 || f.count() != 2 {
		t.Errorf("--force: rc=%d posts=%d", rc, f.count())
	}
}

func TestPUB4_ClickHouseDownIsNotFatal(t *testing.T) {
	f, data, cfg := publishEnv(t, "rev1")
	f.status = http.StatusInternalServerError
	if rc := cmdPublish([]string{"--config", cfg}); rc != 0 || f.count() != 1 {
		t.Fatalf("rc=%d posts=%d", rc, f.count())
	}
	if _, err := os.Stat(filepath.Join(data, "state", "published.rev")); !os.IsNotExist(err) {
		t.Errorf("published.rev written after a failed insert (err=%v)", err)
	}
}

func TestPUB5_NoopWithoutPasswordOrMeta(t *testing.T) {
	f, data, cfg := publishEnv(t, "rev1")
	t.Setenv("WAF_CH_INGEST_PASSWORD", "")
	if rc := cmdPublish([]string{"--config", cfg}); rc != 0 || f.count() != 0 {
		t.Errorf("no password: rc=%d posts=%d", rc, f.count())
	}
	t.Setenv("WAF_CH_INGEST_PASSWORD", "x")
	if err := os.Remove(filepath.Join(data, "runtime", "current", "meta.json")); err != nil {
		t.Fatal(err)
	}
	if rc := cmdPublish([]string{"--config", cfg}); rc != 0 || f.count() != 0 {
		t.Errorf("no meta.json: rc=%d posts=%d", rc, f.count())
	}
}
