package main

import (
	"bytes"
	"os"
	"testing"
)

// joincode.go must read the same codes in every program, the apgo command must be
// the same one everywhere, and the panels share adminoffers.go. They are copies,
// so nothing else keeps them in step.
func TestSharedFilesIdentical(t *testing.T) {
	for _, pair := range [][2]string{
		{"joincode.go", "../client/joincode.go"},
		{"joincode.go", "../desktop/joincode.go"},
		{"adminoffers.go", "../desktop/adminoffers.go"},
		{"cli.go", "../client/cli.go"},
		{"cli.go", "../desktop/cli.go"},
		{"clipanel.go", "../desktop/clipanel.go"},
		{"approvalbind.go", "../desktop/approvalbind.go"},
		{"approvalbind_test.go", "../desktop/approvalbind_test.go"},
	} {
		a, err := os.ReadFile(pair[0])
		if err != nil {
			t.Fatal(err)
		}
		b, err := os.ReadFile(pair[1])
		if os.IsNotExist(err) {
			t.Skip("built outside the repository")
		}
		if err != nil || !bytes.Equal(a, b) {
			t.Errorf("%s differs from %s (%v)", pair[0], pair[1], err)
		}
	}
}
