package main

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// docs/cli.md lists every setting of the programs that run on a server. These
// tests fail when the code and the page no longer agree.

// Read by the code, but not for people to set.
var internalSettings = map[string]bool{
	"HOME": true, "APGO_NET_CHILD": true, "APGO_NETLINK_TEST": true,
	"APGO_SIGPIPE_CHILD": true, "APGO_SIGPIPE_LOG": true, "CREDENTIALS_DIRECTORY": true,
	"APGO_TRUST_BASE": true, "APGO_TRUST_DIR": true, "APGO_KEY_DIR": true, "NODE_SETTINGS_IN_CONFIG": true,
	"CONTROLLER_BASE_URL": true, "ZERO_TRUST_DEFAULT": true,
}

func programSource(t *testing.T, dirs ...string) string {
	t.Helper()
	var b strings.Builder
	for _, d := range dirs {
		files, _ := filepath.Glob(filepath.Join(d, "*.go"))
		for _, f := range files {
			if strings.HasSuffix(f, "_test.go") {
				continue
			}
			src, err := os.ReadFile(f)
			if err != nil {
				t.Fatal(err)
			}
			b.Write(src)
		}
	}
	return b.String()
}

func TestEverySettingIsDocumented(t *testing.T) {
	page, err := os.ReadFile("../docs/cli.md")
	if err != nil {
		t.Skip("the documentation is not here")
	}
	src := programSource(t, ".", "../admin")
	read := map[string]bool{}
	for _, m := range regexp.MustCompile(`(?:Getenv|LookupEnv|\benv\w*)\(\s*"([A-Z][A-Z0-9_]+)"`).FindAllStringSubmatch(src, -1) {
		read[m[1]] = true
	}
	for name := range read {
		if !internalSettings[name] && !strings.Contains(string(page), "`"+name+"`") {
			t.Errorf("%s is read by the code but not in docs/cli.md", name)
		}
	}
	image, _ := os.ReadFile("../apgo-client.containerfile")
	for _, m := range regexp.MustCompile("`([A-Z][A-Z0-9]*_[A-Z0-9_]+)`").FindAllStringSubmatch(string(page), -1) {
		if !strings.HasPrefix(m[1], "CAP_") && !strings.Contains(src, `"`+m[1]+`"`) && !strings.Contains(string(image), "{"+m[1]) {
			t.Errorf("docs/cli.md describes %s, which nothing reads", m[1])
		}
	}
	keys := map[string]bool{}
	for _, m := range regexp.MustCompile(`yaml:"([a-z0-9_]+)`).FindAllStringSubmatch(src, -1) {
		keys[m[1]] = true
	}
	for _, m := range regexp.MustCompile(`(?m)^\|[^|]*\| ((?:`+"`[a-z0-9_.]+`"+`(?:, )?)+) \|`).FindAllStringSubmatch(string(page), -1) {
		for _, k := range regexp.MustCompile("`(?:tun\\.)?([a-z0-9_]+)`").FindAllStringSubmatch(m[1], -1) {
			if strings.Contains(k[1], "_") && !keys[k[1]] {
				t.Errorf("docs/cli.md describes the configuration key %s, which does not exist", k[1])
			}
		}
	}
}

func TestEveryAPIPathInTheDocsExists(t *testing.T) {
	src := programSource(t, ".")
	pages, _ := filepath.Glob("../docs/*.md")
	for _, p := range append(pages, "../README.md") {
		text, err := os.ReadFile(p)
		if err != nil {
			continue
		}
		for _, m := range regexp.MustCompile("[` x]/api/([a-z0-9-]+)").FindAllStringSubmatch(string(text), -1) {
			if m[1] != "rendezvous" && m[1] != "auth-check" && !strings.Contains(src, `"/api/`+m[1]+`"`) {
				t.Errorf("%s names /api/%s, which does not exist", filepath.Base(p), m[1])
			}
		}
	}
}
