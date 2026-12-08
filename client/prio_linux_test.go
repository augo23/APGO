package main

import (
	"os"
	"strconv"
	"syscall"
	"testing"
)

// reniceAllThreads must reach every thread of the process. Raising
// priority (a negative nice) needs real CAP_SYS_NICE; without it, the same
// code path is checked by LOWERING priority, which any process may do.
func TestReniceAllThreads(t *testing.T) {
	want := -5
	set, err := reniceAllThreads(want)
	if set == 0 && (err == syscall.EPERM || err == syscall.EACCES) {
		want = 5
		set, err = reniceAllThreads(want)
	}
	if set == 0 {
		t.Fatalf("no thread reniced: %v", err)
	}
	ents, _ := os.ReadDir("/proc/self/task")
	for _, e := range ents {
		tid, _ := strconv.Atoi(e.Name())
		// The raw syscall returns 20-nice.
		p, err := syscall.Getpriority(syscall.PRIO_PROCESS, tid)
		if err == nil && 20-p != want {
			t.Fatalf("thread %d at nice %d, want %d", tid, 20-p, want)
		}
	}
	if want < 0 {
		reniceAllThreads(0)
	}
}
