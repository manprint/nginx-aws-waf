package docker

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestDK1_Files(t *testing.T) {
	for _, c := range []struct{ role, network, want string }{
		{"node", "host", "node.yml node.host.yml"},
		{"node", "bridge", "node.yml node.bridge.yml"},
		{"central", "bridge", "central.yml"},
		{"all-in-one", "bridge", "node.yml node.bridge.yml central.yml central.bridge.yml"},
		{"all-in-one", "host", "node.yml node.host.yml central.yml central.host.yml"},
	} {
		if got := strings.Join(Files(c.role, c.network), " "); got != c.want {
			t.Errorf("Files(%s, %s) = %q, want %q", c.role, c.network, got, c.want)
		}
	}
}

// fakeDocker puts a docker script first in PATH: it logs its arguments and the
// WAF_* environment to $DOCKER_LOG and prints $DOCKER_OUT.
func fakeDocker(t *testing.T, out string) string {
	t.Helper()
	bin := t.TempDir()
	log := filepath.Join(bin, "log")
	script := "#!/bin/sh\necho \"$* | $WAF_DATA_DIR\" >> \"$DOCKER_LOG\"\nprintf '%s' \"$DOCKER_OUT\"\n"
	if err := os.WriteFile(filepath.Join(bin, "docker"), []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	t.Setenv("DOCKER_LOG", log)
	t.Setenv("DOCKER_OUT", out)
	return log
}

func TestDK2_NewComposeAndCommands(t *testing.T) {
	log := fakeDocker(t, "waf\nvector\n")
	cfg := t.TempDir()
	if err := os.WriteFile(filepath.Join(cfg, "secrets.env"), []byte("X=1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("WAF_COMPOSE_PROJECT", "waf2")
	t.Setenv("WAF_COMPOSE_EXTRA", "deploy/compose/lab.yml::/abs/x.yml")
	c, err := NewCompose(Params{Home: "/h", Role: "node", Network: "bridge", DataDir: "/d", ConfigDir: cfg, Extra: []string{"GF_BIND=1"}})
	if err != nil {
		t.Fatal(err)
	}
	wantFiles := "/h/deploy/compose/node.yml /h/deploy/compose/node.bridge.yml /h/deploy/compose/lab.yml /abs/x.yml /h/deploy/compose/node.bridge-ext.yml"
	if c.Project != "waf2" || strings.Join(c.Files, " ") != wantFiles || c.EnvFile != filepath.Join(cfg, "secrets.env") {
		t.Fatalf("compose = %+v", c)
	}
	if c.Env[len(c.Env)-1] != "GF_BIND=1" {
		t.Errorf("env = %v", c.Env)
	}
	if ok, err := c.Running("vector"); err != nil || !ok {
		t.Errorf("Running(vector) = %v, %v", ok, err)
	}
	if ok, _ := c.Running("clickhouse"); ok {
		t.Error("Running(clickhouse) = true")
	}
	if _, err := c.Exec("waf", "nginx", "-t"); err != nil {
		t.Error(err)
	}
	if err := c.Up(); err != nil {
		t.Error(err)
	}
	if err := c.Restart("vector"); err != nil {
		t.Error(err)
	}
	b, err := os.ReadFile(log)
	if err != nil {
		t.Fatal(err)
	}
	pre := "compose -p waf2 --env-file " + filepath.Join(cfg, "secrets.env") + " -f /h/deploy/compose/node.yml"
	for _, want := range []string{" ps --status running --services | /d", " exec -T waf nginx -t | /d", " up -d --build | /d", " restart vector | /d"} {
		found := false
		for _, l := range strings.Split(string(b), "\n") {
			if strings.HasPrefix(l, pre) && strings.HasSuffix(l, want) {
				found = true
			}
		}
		if !found {
			t.Errorf("no docker call ending in %q:\n%s", want, b)
		}
	}
}

func TestDK3_Health(t *testing.T) {
	fakeDocker(t, "")
	c := &Compose{Project: "waf"}
	if h, err := c.Health("waf"); err != nil || h != "missing" {
		t.Errorf("Health without container = %q, %v", h, err)
	}
	fakeDocker(t, "healthy")
	if h, err := c.Health("waf"); err != nil || h != "healthy" {
		t.Errorf("Health = %q, %v", h, err)
	}
}
