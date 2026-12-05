package main

import (
	"flag"
	"fmt"
	"os"
	"path/filepath"

	"nginxawswaf/wafctl/internal/env"
	"nginxawswaf/wafctl/internal/lists"
)

const listsUsage = "usage: wafctl lists update [--force] [--no-apply] [--script PATH] [--config DIR] | wafctl lists fetch --out DIR"

func cmdLists(args []string) int {
	if len(args) > 0 && args[0] == "fetch" {
		fs := flag.NewFlagSet("lists fetch", flag.ContinueOnError)
		out := fs.String("out", "", "directory for the list files (no guard, no apply)")
		if err := fs.Parse(args[1:]); err != nil || *out == "" {
			return fail("%s", listsUsage)
		}
		if err := os.MkdirAll(*out, 0o755); err != nil {
			return fail("%v", err)
		}
		failed, err := lists.Fetch(os.Stdout, *out)
		if err != nil {
			return fail("lists fetch: %v", err)
		}
		if failed > 0 {
			return fail("lists fetch: %d liste non aggiornate (download fallito)", failed)
		}
		return 0
	}
	if len(args) == 0 || args[0] != "update" {
		return fail("%s", listsUsage)
	}
	fs := flag.NewFlagSet("lists update", flag.ContinueOnError)
	dir := fs.String("config", env.ConfigDir(), "node config directory")
	force := fs.Bool("force", false, "replace lists even when the new one has < 50% of the old entries")
	noApply := fs.Bool("no-apply", false, "do not run wafctl apply after a change")
	script := fs.String("script", "", "fetch script run with OUT=<dir> (default: built-in download of the open feeds)")
	if err := fs.Parse(args[1:]); err != nil {
		return 2
	}
	fetch := lists.HTTPFetcher(os.Stderr)
	if *script != "" {
		fetch = lists.ScriptFetcher(*script, os.Stderr)
	}
	res, changed, err := lists.Update(lists.Options{
		ListsDir: filepath.Join(env.DataDir(), "lists"),
		Force:    *force,
		Fetch:    fetch,
	})
	if err != nil {
		return fail("lists update: %v (no list was replaced)", err)
	}
	lists.Table(os.Stdout, res)
	if !changed {
		fmt.Println("no list changed: apply skipped")
		return 0
	}
	if *noApply {
		fmt.Println("lists changed: run wafctl apply to reload")
		return 0
	}
	fmt.Println("lists changed: applying")
	return doApply(*dir, false)
}
