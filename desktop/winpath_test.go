package main

import "testing"

func TestWithPathEntry(t *testing.T) {
	const dir = `C:\Program Files\APGO\cli`
	for _, c := range []struct {
		path string
		add  bool
		want string
		mod  bool
	}{
		{`%SystemRoot%\system32;C:\Tools`, true, `%SystemRoot%\system32;C:\Tools;` + dir, true},
		{`C:\Tools;`, true, `C:\Tools;` + dir, true},
		{``, true, dir, true},
		{`C:\Tools;c:\program files\apgo\CLI\`, true, `C:\Tools;c:\program files\apgo\CLI\`, false},
		{`C:\Tools;"` + dir + `";%A%`, false, `C:\Tools;%A%`, true},
		{`C:\Tools;;C:\Program Files\APGO`, false, `C:\Tools;;C:\Program Files\APGO`, false},
	} {
		got, mod := withPathEntry(c.path, dir, c.add)
		if got != c.want || mod != c.mod {
			t.Errorf("withPathEntry(%q, %v) = %q, %v; want %q, %v", c.path, c.add, got, mod, c.want, c.mod)
		}
	}
}
