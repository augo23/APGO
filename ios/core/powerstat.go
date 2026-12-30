package overlaymobile

// powerstat.go counts what the overlay costs this phone, so that "it uses too
// much battery" can be answered with numbers from the phone itself: how long it
// was silent, how often it woke the radio, and what for. The apps show it under
// Settings, Battery use. It stays on the phone.

import (
	"encoding/json"
	"fmt"
	"maps"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

const (
	powerStatFile = "power-stats.json"
	powerStatDays = 7
	// radioTail is about how long a cellular modem stays at full power after a
	// packet.
	radioTail = 10 * time.Second
)

// powerDay is what one day cost.
type powerDay struct {
	Day     string         `json:"day"`
	Mode    [3]float64     `json:"mode"` // seconds in each powerMode
	Wakes   int64          `json:"wakes"`
	Radio   float64        `json:"radio"` // seconds
	Sent    int64          `json:"sent"`
	Recv    int64          `json:"recv"`
	Bytes   int64          `json:"bytes"`
	CPU     float64        `json:"cpu"` // seconds
	MemPeak int64          `json:"mem"`
	Light   int64          `json:"light"`
	Resumes map[string]int `json:"resumes,omitempty"`
	Starts  int            `json:"starts"`
	Killed  int            `json:"killed"`
}

type powerStats struct {
	Running bool       `json:"running"` // no Stop since the last start
	Days    []powerDay `json:"days"`    // oldest first
}

var (
	// Written for every packet.
	statNet, statWakes, statRadio, statSent, statRecv, statBytes, statLight atomic.Int64

	statMu   sync.Mutex
	stats    powerStats
	statPath string    // "" = not running
	statMode powerMode // since statAt
	statAt   time.Time
	statCPU  time.Duration
)

// noteRadio counts a packet on the phone's own network connection.
func noteRadio(sent bool, n int) {
	now := time.Now().UnixNano()
	if gap := now - statNet.Swap(now); gap < 0 || gap > int64(radioTail) {
		statWakes.Add(1)
		statRadio.Add(int64(radioTail))
	} else {
		statRadio.Add(gap)
	}
	if sent {
		statSent.Add(1)
	} else {
		statRecv.Add(1)
	}
	statBytes.Add(int64(n))
}

// statDay is the entry for t's day, under statMu.
func statDay(t time.Time) *powerDay {
	key := t.Format("2006-01-02")
	for i := range stats.Days {
		if stats.Days[i].Day == key {
			return &stats.Days[i]
		}
	}
	stats.Days = append(stats.Days, powerDay{Day: key, Resumes: map[string]int{}})
	if n := len(stats.Days) - powerStatDays; n > 0 {
		stats.Days = slices.Delete(stats.Days, 0, n)
	}
	return &stats.Days[len(stats.Days)-1]
}

// processCost is the processor time this process has used, and its peak memory.
func processCost() (cpu time.Duration, mem int64) {
	var ru syscall.Rusage
	if syscall.Getrusage(syscall.RUSAGE_SELF, &ru) != nil {
		return 0, 0
	}
	mem = int64(ru.Maxrss)
	if !maxrssInBytes {
		mem *= 1024
	}
	return time.Duration(ru.Utime.Nano() + ru.Stime.Nano()), mem
}

// statTake moves the counters into the days they belong to, under statMu.
func statTake(now time.Time) {
	now = now.Round(0)
	for from := statAt; from.Before(now); {
		y, m, d := from.Date()
		to := time.Date(y, m, d+1, 0, 0, 0, 0, from.Location())
		if to.After(now) || !to.After(from) {
			to = now
		}
		statDay(from).Mode[statMode] += to.Sub(from).Seconds()
		from = to
	}
	statAt = now
	d := statDay(now)
	d.Wakes += statWakes.Swap(0)
	d.Radio += time.Duration(statRadio.Swap(0)).Seconds()
	d.Sent += statSent.Swap(0)
	d.Recv += statRecv.Swap(0)
	d.Bytes += statBytes.Swap(0)
	d.Light += statLight.Swap(0)
	cpu, mem := processCost()
	d.CPU += max(0, cpu-statCPU).Seconds()
	statCPU = cpu
	d.MemPeak = max(d.MemPeak, mem)
}

func statSave() {
	if b, err := json.Marshal(stats); err == nil {
		_ = writeFileNoFollow(statPath, b, 0o600)
	}
}

// statStart begins counting for a run of the tunnel. A last run without a Stop
// was ended by the system: out of memory, an update, a restart of the phone.
func statStart(dir string) {
	statMu.Lock()
	defer statMu.Unlock()
	statPath, stats = filepath.Join(dir, powerStatFile), powerStats{}
	if b, err := readStateFile(statPath); err == nil {
		_ = json.Unmarshal(b, &stats)
	}
	for _, c := range []*atomic.Int64{&statNet, &statWakes, &statRadio, &statSent, &statRecv, &statBytes, &statLight} {
		c.Store(0)
	}
	statMode, statAt = modeActive, time.Now().Round(0)
	statCPU, _ = processCost()
	d := statDay(statAt)
	d.Starts++
	if stats.Running {
		d.Killed++
	}
	stats.Running = true
	statSave()
}

func statStop() {
	statMu.Lock()
	defer statMu.Unlock()
	if statPath == "" {
		return
	}
	statTake(time.Now())
	stats.Running = false
	statSave()
	statPath = ""
}

// statSetMode is called with every change of mode. Going dormant is the moment
// to save: from then on the system may end us.
func statSetMode(m powerMode, why string) {
	statMu.Lock()
	defer statMu.Unlock()
	if statPath == "" {
		return
	}
	statTake(time.Now())
	statMode = m
	if why != "" {
		d := statDay(statAt)
		if d.Resumes == nil {
			d.Resumes = map[string]int{}
		}
		d.Resumes[why]++
	}
	if m == modeDormant {
		statSave()
	}
}

// PowerReport is the text the apps show under "Battery use": one paragraph per
// day, newest first. "" when the overlay is not running.
func PowerReport() string {
	statMu.Lock()
	defer statMu.Unlock()
	if statPath == "" {
		return ""
	}
	statTake(time.Now())
	var out []string
	if old := oldPeerNames(); len(old) > 0 {
		out = append(out, "These devices run an older version of APGO and keep waking this phone. Update them: "+
			strings.Join(old, ", "))
	}
	for i := len(stats.Days) - 1; i >= 0; i-- {
		out = append(out, stats.Days[i].text())
	}
	return strings.Join(out, "\n\n")
}

func (d *powerDay) text() string {
	span := func(sec float64) string {
		t := time.Duration(sec * float64(time.Second))
		switch {
		case t >= time.Hour:
			return fmt.Sprintf("%d h %d min", int(t.Hours()), int(t.Minutes())%60)
		case t >= time.Minute:
			return fmt.Sprintf("%d min", int(t.Minutes()))
		}
		return fmt.Sprintf("%d s", int(t.Seconds()))
	}
	var b strings.Builder
	fmt.Fprintf(&b, "%s\n", d.Day)
	fmt.Fprintf(&b, "Silent %s, keeping reachable %s, at full speed %s\n",
		span(d.Mode[modeDormant]), span(d.Mode[modeResting]), span(d.Mode[modeActive]))
	fmt.Fprintf(&b, "Radio woken %d times, on for about %s\n", d.Wakes, span(d.Radio))
	fmt.Fprintf(&b, "Packets: %d sent, %d received, %.1f MB\n", d.Sent, d.Recv, float64(d.Bytes)/1e6)
	fmt.Fprintf(&b, "Processor %s, memory at most %d MB\n", span(d.CPU), d.MemPeak>>20)
	total := 0
	var why []string
	for _, k := range slices.Sorted(maps.Keys(d.Resumes)) {
		total += d.Resumes[k]
		why = append(why, fmt.Sprintf("%s: %d", k, d.Resumes[k]))
	}
	fmt.Fprintf(&b, "Left the silent mode %d times", total)
	if total > 0 {
		fmt.Fprintf(&b, " (%s)", strings.Join(why, "; "))
	}
	fmt.Fprintf(&b, "\nSmall requests sent without leaving it: %d\n", d.Light)
	fmt.Fprintf(&b, "Started %d times, %d of them after the system had ended it", d.Starts, d.Killed)
	return b.String()
}
