// Package publish turns the explain report of every site into waf.site_rules rows: the "Rules"
// page of an AWS Web ACL (groups with WCU, rule actions, custom rules, settings) that feeds the
// Grafana rule/WCU panels of the all-in-one deploys.
package publish

import (
	"bytes"
	"encoding/json"
	"regexp"
	"slices"
	"strings"

	"nginxawswaf/wafctl/internal/explain"
)

// Row is one waf.site_rules row (JSONEachRow).
type Row struct {
	TS        string `json:"ts"`
	NodeID    string `json:"node_id"`
	SiteID    string `json:"site_id"`
	ConfigRev string `json:"config_rev"`
	Position  int    `json:"position"`
	Kind      string `json:"kind"` // group | managed | custom | setting | path_override | scope_down
	RuleGroup string `json:"rule_group"`
	RuleName  string `json:"rule_name"`
	Default   string `json:"default_action"`
	Effective string `json:"effective_action"`
	Origin    string `json:"origin"`
	Fidelity  string `json:"fidelity"`
	WCU       int    `json:"wcu"`
	Detail    string `json:"detail"`
}

// "1. [slot] Name action: match (origin)", as written by explain.Build.
var (
	customRe = regexp.MustCompile(`^\d+\.\s*(?:\[([^\]]*)\]\s*)?(\S+)\s+(\w+):\s*.*?(?:\s*\(([^()]*)\))?$`)
	labelRe  = regexp.MustCompile(`label \S+`)
)

// CustomWCU estimates the WCU of a custom rule (AWS: label/geo/ip/size 1, regex 3, minimum 1).
func CustomWCU(text string) int {
	t := labelRe.ReplaceAllString(strings.ToLower(text), "label ")
	w := strings.Count(t, "label ") + strings.Count(t, "geo") + strings.Count(t, "ip ") +
		strings.Count(t, "size") + 3*strings.Count(t, "regex")
	return max(w, 1)
}

// SiteRows lists the rows of one site in report order; base carries ts, node, site and rev.
func SiteRows(base Row, r *explain.Report, groupWCU map[string]int) []Row {
	var rows []Row
	add := func(x Row) {
		x.TS, x.NodeID, x.SiteID, x.ConfigRev, x.Position = base.TS, base.NodeID, base.SiteID, base.ConfigRev, len(rows)
		x.Default, x.Effective = strings.ToUpper(x.Default), strings.ToUpper(x.Effective)
		rows = append(rows, x)
	}
	seen := map[string]bool{}
	for _, m := range r.Rules {
		if !seen[m.Group] {
			seen[m.Group] = true
			add(Row{Kind: "group", RuleGroup: m.Group, Effective: "enabled", WCU: groupWCU[m.Group]})
		}
		add(Row{Kind: "managed", RuleGroup: m.Group, RuleName: m.Rule, Default: m.Default, Effective: m.Effective,
			Origin: m.Origin, Fidelity: m.Fidelity})
	}
	for _, c := range r.CustomRules {
		x := Row{Kind: "custom", RuleGroup: "custom:" + r.Site, RuleName: cut(c, 60), WCU: CustomWCU(c), Detail: c}
		if m := customRe.FindStringSubmatch(c); m != nil {
			x.RuleName, x.Default, x.Effective = m[2], m[3], m[3]
			if x.Origin = m[4]; m[1] != "" {
				x.Origin += " [" + m[1] + "]"
			}
			x.Origin = strings.TrimSpace(x.Origin)
		}
		add(x)
	}
	for _, k := range sortedKeys(r.Settings) {
		v := r.Settings[k]
		x := Row{Kind: "setting", RuleName: k, Detail: v}
		if k == "mode" {
			x.Effective = cut(v, 20)
		}
		if k == "rate_limit" && v != "none" {
			x.WCU = 2
		}
		add(x)
	}
	for _, p := range r.PathOver {
		add(Row{Kind: "path_override", Detail: p})
	}
	for _, k := range sortedKeys(r.ScopeDowns) {
		add(Row{Kind: "scope_down", RuleGroup: k, Detail: r.ScopeDowns[k]})
	}
	add(Row{Kind: "setting", RuleName: "profiles", Detail: strings.Join(r.Profiles, " → ")})
	return rows
}

// JSONLines encodes rows as JSONEachRow.
func JSONLines(rows []Row) *bytes.Buffer {
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	for _, r := range rows {
		_ = enc.Encode(r) // plain strings and ints: cannot fail
	}
	return &b
}

func cut(s string, n int) string {
	if r := []rune(s); len(r) > n {
		return string(r[:n])
	}
	return s
}

func sortedKeys(m map[string]string) []string {
	k := make([]string, 0, len(m))
	for s := range m {
		k = append(k, s)
	}
	slices.Sort(k)
	return k
}
