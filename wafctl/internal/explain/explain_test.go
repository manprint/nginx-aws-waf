package explain

import (
	"bytes"
	"strings"
	"testing"

	"nginxawswaf/wafctl/internal/catalog"
	"nginxawswaf/wafctl/internal/config"
)

func build(t *testing.T, site string, bypass bool) *Report {
	t.Helper()
	cat, err := catalog.Load("../../../waf/catalog/rules.yaml")
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := config.Load("../render/testdata/config")
	if err != nil {
		t.Fatal(err)
	}
	e, err := config.Effective(cfg, site, cat, bypass)
	if err != nil {
		t.Fatal(err)
	}
	return Build(e, cat)
}

func row(r *Report, rule string) *RuleRow {
	for i := range r.Rules {
		if r.Rules[i].Rule == rule {
			return &r.Rules[i]
		}
	}
	return nil
}

func TestEXP1_BuildTuned(t *testing.T) {
	r := build(t, "tuned", false)
	if x := row(r, "SizeRestrictions_BODY"); x == nil || x.Default != "block" || x.Effective != "count" || x.Origin == "default" {
		t.Errorf("SizeRestrictions_BODY row = %+v", x)
	}
	if x := row(r, "NoUserAgent_HEADER"); x == nil || x.Effective != x.Default || x.Origin != "default" {
		t.Errorf("NoUserAgent_HEADER row = %+v", x)
	}
	if sd := r.ScopeDowns["AWSManagedRulesKnownBadInputsRuleSet"]; !strings.Contains(sd, "/static-ok/") || !strings.Contains(sd, "NOT") {
		t.Errorf("scope-down = %q", sd)
	}
	if len(r.CustomRules) != 1 || !strings.HasPrefix(r.CustomRules[0], "1. [after:AWSManagedRulesCommonRuleSet] BlockLargeBodyOutsideRpc block: ") {
		t.Errorf("custom rules = %q", r.CustomRules)
	}
	if len(r.PathOver) != 1 || r.PathOver[0] != "/files/: RestrictedExtensions_URIPATH=count" {
		t.Errorf("path overrides = %q", r.PathOver)
	}
	if !strings.HasPrefix(r.Settings["body_limit"], "16384 ") || r.Settings["rate_limit"] != "none" ||
		!strings.Contains(r.Settings["client_ip"], "trusted=0.0.0.0/0,::/0") {
		t.Errorf("settings = %v", r.Settings)
	}
	if !strings.HasPrefix(r.Compat, "nginx-only (") {
		t.Errorf("compat = %q", r.Compat)
	}
}

func TestEXP2_BypassCountsEverything(t *testing.T) {
	r := build(t, "demo", true)
	for _, x := range r.Rules {
		if !strings.HasSuffix(x.Origin, "(mode count)") {
			t.Fatalf("bypass row %+v: origin without (mode count)", x)
		}
	}
	if !strings.HasPrefix(r.Settings["mode"], "count ") {
		t.Errorf("mode = %q", r.Settings["mode"])
	}
}

func TestEXP3_Write(t *testing.T) {
	r := build(t, "tuned", false)
	var tb, jb bytes.Buffer
	if err := Write(&tb, r, "table"); err != nil {
		t.Fatal(err)
	}
	for _, s := range []string{"site tuned", "GROUP", "SizeRestrictions_BODY", "path overrides (nginx-only):", "compat: nginx-only"} {
		if !strings.Contains(tb.String(), s) {
			t.Errorf("table output without %q", s)
		}
	}
	if err := Write(&jb, r, "json"); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(jb.String(), `"site": "tuned"`) {
		t.Errorf("json output: %.200s", jb.String())
	}
}

func TestEXP4_CondString(t *testing.T) {
	c := config.Cond{URIPath: &config.StrMatch{StartsWith: "/a/"}, Negate: true}
	if s := CondString(c); !strings.Contains(s, "/a/") || !strings.Contains(s, "NOT") {
		t.Errorf("CondString = %q", s)
	}
}
