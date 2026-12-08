//go:build !linux

package main

// raiseProcessPriority is Linux-only (prio_linux.go).
func raiseProcessPriority() {}
