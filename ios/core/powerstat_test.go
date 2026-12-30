package overlaymobile

import (
	"os"
	"strings"
	"testing"
	"time"
)

// The battery report survives a restart, notices a run that the system ended,
// and splits the time at midnight.
func TestPowerStats(t *testing.T) {
	dir := t.TempDir()
	if PowerReport() != "" {
		t.Fatal("a report although nothing runs")
	}
	statStart(dir)
	noteRadio(true, 100)
	noteRadio(false, 200)
	statNet.Store(time.Now().Add(-2 * radioTail).UnixNano())
	noteRadio(false, 300)
	statLight.Add(1)
	statSetMode(modeDormant, "") // saved here
	statStart(dir)               // no statStop before it
	statSetMode(modeResting, "the app was opened")

	statMu.Lock()
	now := time.Date(2026, 3, 5, 1, 0, 0, 0, time.Local)
	statMode, statAt = modeDormant, now.Add(-3*time.Hour)
	statTake(now)
	before, after := statDay(now.Add(-2 * time.Hour)).Mode[modeDormant], statDay(now).Mode[modeDormant]
	stats.Days = stats.Days[:1]
	d := stats.Days[0]
	statAt = time.Now().Round(0)
	statMu.Unlock()
	if before != 7200 || after != 3600 {
		t.Fatalf("3 hours around midnight counted as %v s and %v s", before, after)
	}
	if d.Wakes != 2 || d.Sent != 1 || d.Recv != 2 || d.Bytes != 600 || d.Light != 1 {
		t.Fatalf("counted %+v", d)
	}
	if d.Starts != 2 || d.Killed != 1 || d.Resumes["the app was opened"] != 1 {
		t.Fatalf("starts and resumes: %+v", d)
	}
	r := PowerReport()
	for _, want := range []string{"Radio woken 2 times", "the app was opened: 1", "Started 2 times, 1 of them"} {
		if !strings.Contains(r, want) {
			t.Fatalf("%q is missing in:\n%s", want, r)
		}
	}
	statStop()
	statStart(dir)
	statMu.Lock()
	killed := stats.Days[0].Killed
	statMu.Unlock()
	statStop()
	if killed != 1 {
		t.Fatal("a run ended with Stop counts as killed")
	}
	if _, err := os.Stat(dir + "/" + powerStatFile); err != nil {
		t.Fatal(err)
	}
}

func BenchmarkNoteRadio(b *testing.B) {
	for b.Loop() {
		noteRadio(true, 100)
	}
}
