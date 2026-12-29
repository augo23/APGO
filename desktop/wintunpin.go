package main

// wintunSHA256 pins wintun.dll 0.14.1, per architecture. The elevated client
// loads it, but it is copied from the per-user install folder, which any
// program running as the user can write. windows/install.ps1 has the same
// values, and release/build-release.sh pins the archive they come from; bump
// them together (https://www.wintun.net/).
var wintunSHA256 = map[string]string{
	"amd64": "e5da8447dc2c320edc0fc52fa01885c103de8c118481f683643cacc3220dafce",
	"arm64": "f7ba89005544be9d85231a9e0d5f23b2d15b3311667e2dad0debd344918a3f80",
}

// verifyWintunPS returns PowerShell that deletes $bin\wintun.dll and stops if
// it is not the pinned file. It checks the copy in the protected folder, which
// can no longer be swapped, and uses .NET directly: a cmdlet such as
// Get-FileHash could be shadowed by a module in the user's own folder.
func verifyWintunPS(arch string) string {
	want := wintunSHA256[arch]
	if want == "" {
		return ""
	}
	return "$w = Join-Path $bin 'wintun.dll'\n" +
		"if ([IO.File]::Exists($w)) {\n" +
		"  $h = [Security.Cryptography.SHA256]::Create()\n" +
		"  $got = [BitConverter]::ToString($h.ComputeHash([IO.File]::ReadAllBytes($w))).Replace('-', '')\n" +
		"  if ($got -ne '" + want + "') { [IO.File]::Delete($w); throw 'wintun.dll is not the official file; reinstall APGO' }\n" +
		"}\n"
}
