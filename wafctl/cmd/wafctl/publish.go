package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"nginxawswaf/wafctl/internal/bypass"
	"nginxawswaf/wafctl/internal/ch"
	"nginxawswaf/wafctl/internal/config"
	"nginxawswaf/wafctl/internal/env"
	"nginxawswaf/wafctl/internal/explain"
	"nginxawswaf/wafctl/internal/publish"
	"nginxawswaf/wafctl/internal/render"
)

// cmdPublish writes the active config of every site into ClickHouse waf.site_rules (all-in-one
// image, after each reload). No-op without WAF_CH_INGEST_PASSWORD or when the active rev is already
// published; ClickHouse down is not an error (the next reload retries).
func cmdPublish(args []string) int {
	fs := flag.NewFlagSet("publish", flag.ContinueOnError)
	dir := fs.String("config", env.ConfigDir(), "node config directory")
	force := fs.Bool("force", false, "publish even if the active rev was already published")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	pwd := os.Getenv("WAF_CH_INGEST_PASSWORD")
	if pwd == "" {
		return 0
	}
	var meta render.Meta
	if b, err := os.ReadFile(filepath.Join(env.DataDir(), "runtime", "current", "meta.json")); err != nil || json.Unmarshal(b, &meta) != nil {
		return 0
	}
	state := filepath.Join(env.DataDir(), "state", "published.rev")
	if old, err := os.ReadFile(state); err == nil && !*force && strings.TrimSpace(string(old)) == meta.ConfigRev {
		return 0
	}
	cat, err := loadCatalog()
	if err != nil {
		return fail("%v", err)
	}
	cfg, err := config.Load(*dir)
	if err != nil {
		return fail("%v", err)
	}
	st, err := bypass.Load(bypass.Path(*dir))
	if err != nil {
		return fail("%v", err)
	}
	wcu := map[string]int{}
	for _, g := range cat.Groups {
		wcu[g.Name] = g.WCU
	}
	base := publish.Row{TS: time.Now().UTC().Format("2006-01-02 15:04:05.000"), NodeID: meta.NodeID, ConfigRev: meta.ConfigRev}
	var rows []publish.Row
	for _, site := range meta.Sites {
		e, err := config.Effective(cfg, site, cat, st.Active(nowFn())[site])
		if err != nil {
			fmt.Fprintf(os.Stderr, "wafctl publish: %s: %v\n", site, err)
			continue
		}
		base.SiteID = site
		rows = append(rows, publish.SiteRows(base, explain.Build(e, cat), wcu)...)
	}
	if len(rows) == 0 {
		return 0
	}
	c := &ch.Client{URL: strings.TrimRight(envOr("WAF_CH_URL", "http://clickhouse:8123"), "/"),
		User: envOr("WAF_CH_INGEST_USER", "waf_ingest"), Password: pwd, HTTP: &http.Client{Timeout: 10 * time.Second}}
	if err := c.Insert(context.Background(), "waf.site_rules", publish.JSONLines(rows)); err != nil {
		fmt.Fprintf(os.Stderr, "wafctl publish: %v (retried at the next reload)\n", err)
		return 0
	}
	if err := os.MkdirAll(filepath.Dir(state), 0o755); err != nil {
		return fail("%v", err)
	}
	if err := os.WriteFile(state, []byte(meta.ConfigRev), 0o644); err != nil {
		return fail("%v", err)
	}
	fmt.Fprintf(os.Stderr, "wafctl publish: config %s published (%d rows)\n", meta.ConfigRev, len(rows))
	return 0
}

func envOr(k, d string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return d
}
