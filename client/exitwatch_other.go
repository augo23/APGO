//go:build !darwin

package main

// checkExitNAT is only needed on macOS, where the NAT rule names one network
// interface. The Linux and Windows rules cover whichever one is in use.
func checkExitNAT() string { return "" }
