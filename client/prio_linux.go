package main

// prio_linux.go raises this process's CPU priority.
//
// A LAN ping is answered by the kernel however busy the machine is. An
// overlay ping is not: it has to wake this process on BOTH ends, and on a
// host busy with other work (pods, seeders, builds) a woken process can wait
// several milliseconds for a CPU. Two nodes on the same switch then showed a
// flat 0.2 ms LAN ping but 3-20 ms spikes over the overlay. The client uses
// little CPU, so letting it run first costs the rest of the machine almost
// nothing.
//
// Linux keeps a nice value per THREAD, and new threads inherit their
// creator's, so every existing thread is reniced, twice: the second pass
// catches threads the Go runtime started during the first.
//
// APGO_NICE sets the value (default -10; 0 or "off" leaves the priority
// alone). Without CAP_SYS_NICE (not root, a rootless container, or one
// without that capability) this logs once and changes nothing.

import (
	"log"
	"os"
	"strconv"
	"strings"
	"syscall"
	"time"
)

const defaultNice = -10

func raiseProcessPriority() {
	nice := defaultNice
	if v := strings.TrimSpace(os.Getenv("APGO_NICE")); v != "" {
		if v == "off" {
			return
		}
		n, err := strconv.Atoi(v)
		if err != nil || n < -20 || n > 19 {
			log.Printf("[prio] ignoring APGO_NICE=%q (want -20..19 or off)", v)
		} else {
			nice = n
		}
	}
	if nice == 0 {
		return
	}
	set, err := reniceAllThreads(nice)
	if set == 0 {
		log.Printf("[prio] could not raise CPU priority (nice %d): %v — overlay latency may spike on a busy host; give the container CAP_SYS_NICE or set APGO_NICE=off", nice, err)
		return
	}
	go func() {
		time.Sleep(3 * time.Second)
		reniceAllThreads(nice)
	}()
	log.Printf("[prio] running at nice %d (APGO_NICE)", nice)
}

func reniceAllThreads(nice int) (int, error) {
	ents, err := os.ReadDir("/proc/self/task")
	if err != nil {
		return 0, err
	}
	set := 0
	var last error
	for _, e := range ents {
		tid, err := strconv.Atoi(e.Name())
		if err != nil {
			continue
		}
		if err := syscall.Setpriority(syscall.PRIO_PROCESS, tid, nice); err != nil {
			last = err
			continue
		}
		set++
	}
	return set, last
}
