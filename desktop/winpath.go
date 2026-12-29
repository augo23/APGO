package main

import "strings"

// withPathEntry returns a Windows PATH with dir added at its end, or taken out,
// and whether that changed anything. All other entries stay exactly as written:
// they can hold %VARIABLES% and be quoted.
func withPathEntry(path, dir string, add bool) (string, bool) {
	same := func(e string) bool {
		return strings.EqualFold(strings.TrimRight(strings.Trim(strings.TrimSpace(e), `"`), `\`), strings.TrimRight(dir, `\`))
	}
	var keep []string
	found := false
	for _, e := range strings.Split(path, ";") {
		if same(e) {
			found = true
			continue
		}
		keep = append(keep, e)
	}
	if found == add {
		return path, false
	}
	if !add {
		return strings.Join(keep, ";"), true
	}
	if path = strings.TrimRight(path, ";"); path != "" {
		path += ";"
	}
	return path + dir, true
}
