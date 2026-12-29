package main

import (
	"os"
	"strings"
	"testing"
)

// The installer script and the elevated copy must pin the same wintun.dll, or
// an install that passed the first check would fail the second.
func TestWintunPinsMatchInstaller(t *testing.T) {
	b, err := os.ReadFile("../windows/install.ps1")
	if err != nil {
		t.Fatal(err)
	}
	for arch, sum := range wintunSHA256 {
		if !strings.Contains(string(b), "'"+arch+"' = '"+sum+"'") {
			t.Errorf("windows/install.ps1 does not pin wintun.dll for %s to %s", arch, sum)
		}
		if !strings.Contains(verifyWintunPS(arch), sum) {
			t.Errorf("the elevated step does not check wintun.dll for %s", arch)
		}
	}
}
