package main

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// Every apgo command that the documentation shows exists, with the options and
// settings it shows, and docs/cli.md shows every command.
func TestDocumentedCommandsExist(t *testing.T) {
	var pages []string
	for _, g := range []string{"../README.md", "../docs/*.md", "../*/README.md"} {
		m, _ := filepath.Glob(g)
		pages = append(pages, m...)
	}
	if len(pages) == 0 {
		t.Skip("the documentation is not here")
	}
	cmds := map[string]cliCommand{"help": {}}
	for _, l := range [][]cliCommand{cliNodeCommands(), cliPanelCommands(), cliDesktopCommands()} {
		for _, c := range l {
			cmds[c.name] = c
		}
	}
	shown := map[string]bool{}
	// In a code block, or between backticks.
	call := regexp.MustCompile("(?m)(?:`|^(?:\\$ |sudo )?(?:\\./)?|\\| )(?:\\./)?apgo ([a-z][a-z0-9-]*)([^`\n]*)")
	for _, p := range pages {
		b, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		for _, m := range call.FindAllStringSubmatch(string(b), -1) {
			c, ok := cmds[m[1]]
			if m[1] == "path" { // Windows only
				continue
			}
			if !ok {
				t.Errorf("%s shows apgo %s, which does not exist", p, m[1])
				continue
			}
			if strings.HasSuffix(p, "docs/cli.md") {
				shown[m[1]] = true
			}
			rest, _, _ := strings.Cut(m[2], "#")
			if m[1] == "set" {
				for _, s := range regexp.MustCompile(`([a-z0-9_]+)=`).FindAllStringSubmatch(rest, -1) {
					if cliSetKinds[s[1]] == "" {
						t.Errorf("%s shows apgo set %s=, which does not exist", p, s[1])
					}
				}
			}
			for _, f := range regexp.MustCompile(`--([a-z-]+)`).FindAllStringSubmatch(rest, -1) {
				if !strings.Contains(" "+c.flags+" yes json net=", " "+f[1]) {
					t.Errorf("%s shows apgo %s --%s, which does not exist", p, m[1], f[1])
				}
			}
		}
	}
	for name := range cmds {
		if !shown[name] {
			t.Errorf("docs/cli.md does not show apgo %s", name)
		}
	}
}

// Links between the documents, and to files, lead somewhere.
func TestDocumentLinks(t *testing.T) {
	var pages []string
	for _, g := range []string{"../README.md", "../docs/*.md", "../*/README.md"} {
		m, _ := filepath.Glob(g)
		pages = append(pages, m...)
	}
	anchor := func(heading string) string {
		heading = regexp.MustCompile(`\[([^\]]*)\]\([^)]*\)`).ReplaceAllString(heading, "$1")
		heading = regexp.MustCompile("[^\\p{L}\\p{N} _-]").ReplaceAllString(strings.ToLower(heading), "")
		return strings.ReplaceAll(strings.TrimSpace(heading), " ", "-")
	}
	for _, p := range pages {
		b, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		for _, m := range regexp.MustCompile(`\]\(([^)\s]+)\)`).FindAllStringSubmatch(string(b), -1) {
			if strings.Contains(m[1], "://") {
				continue
			}
			file, frag, _ := strings.Cut(m[1], "#")
			target := p
			if file != "" {
				target = filepath.Join(filepath.Dir(p), file)
			}
			to, err := os.ReadFile(target)
			if err != nil {
				if st, e := os.Stat(target); e != nil || !st.IsDir() {
					t.Errorf("%s links to %s, which is not there", p, m[1])
				}
				continue
			}
			found := frag == ""
			for _, h := range regexp.MustCompile(`(?m)^#+ (.+)$`).FindAllStringSubmatch(string(to), -1) {
				found = found || anchor(h[1]) == frag
			}
			if !found {
				t.Errorf("%s links to %s, which has no such heading", p, m[1])
			}
		}
	}
}
