package publish

import (
	"encoding/json"
	"strings"
	"testing"

	"nginxawswaf/wafctl/internal/explain"
)

func TestPUB1_SiteRows(t *testing.T) {
	r := &explain.Report{Site: "s", Profiles: []string{"base", "odoo"},
		Rules: []explain.RuleRow{{Group: "G", Rule: "R1", Default: "block", Effective: "count", Origin: "site", Fidelity: "approx"},
			{Group: "G", Rule: "R2", Default: "block", Effective: "block", Origin: "default", Fidelity: "exact"}},
		CustomRules: []string{`1. [after:G] Rl block: label awswaf:x AND uri_path regex "a" (site)`, "garbage"},
		PathOver:    []string{"/x: R1=allow"},
		ScopeDowns:  map[string]string{"G": `NOT uri_path starts_with "/s"`},
		Settings:    map[string]string{"rate_limit": "100/60s block", "mode": "enforce (default)"}}
	rows := SiteRows(Row{TS: "t", NodeID: "n", SiteID: "s", ConfigRev: "rev"}, r, map[string]int{"G": 700})
	var got []string
	for i, x := range rows {
		if x.Position != i || x.TS != "t" || x.NodeID != "n" || x.SiteID != "s" || x.ConfigRev != "rev" {
			t.Fatalf("row %d: base fields %+v", i, x)
		}
		got = append(got, strings.Join([]string{x.Kind, x.RuleGroup, x.RuleName, x.Default, x.Effective, x.Origin, x.Fidelity}, "|")+
			"|"+string(rune('0'+x.WCU%10)))
	}
	want := []string{
		"group|G|||ENABLED|||0", // 700 % 10
		"managed|G|R1|BLOCK|COUNT|site|approx|0",
		"managed|G|R2|BLOCK|BLOCK|default|exact|0",
		"custom|custom:s|Rl|BLOCK|BLOCK|site [after:G]||4", // label + regex
		"custom|custom:s|garbage|||||1",
		"setting||mode||ENFORCE (DEFAULT)|||0",
		"setting||rate_limit|||||2",
		"path_override|||||||0",
		"scope_down|G||||||0",
		"setting||profiles|||||0",
	}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Fatalf("got\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	if rows[0].WCU != 700 || rows[len(rows)-1].Detail != "base → odoo" {
		t.Fatalf("wcu/profiles: %+v %+v", rows[0], rows[len(rows)-1])
	}
	var back Row
	line, _, _ := strings.Cut(JSONLines(rows[3:4]).String(), "\n")
	if err := json.Unmarshal([]byte(line), &back); err != nil || back != rows[3] || !strings.Contains(line, `"default_action":"BLOCK"`) {
		t.Fatalf("json %q: %v", line, err)
	}
}

func TestPUB2_CustomWCU(t *testing.T) {
	for in, want := range map[string]int{
		"x":                                1,
		`label geo-region AND geo IN [IT]`: 2, // the label name does not count
		`ip IN list AND size > 10 AND regex "a" AND regex "b"`: 8,
	} {
		if got := CustomWCU(in); got != want {
			t.Errorf("%q: %d, want %d", in, got, want)
		}
	}
}
