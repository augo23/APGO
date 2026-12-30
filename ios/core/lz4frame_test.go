package overlaymobile

import (
	"bytes"
	"io"
	"math/rand"
	"runtime/debug"
	"slices"
	"testing"

	"github.com/pierrec/lz4/v4"
)

func lz4Sample(n int) []byte {
	words := []string{"GET ", "/index.html ", "HTTP/1.1\r\n", "Host: ", "a.example", "\r\n", "0123456789"}
	r := rand.New(rand.NewSource(int64(n)))
	var b []byte
	for len(b) < n {
		b = append(b, words[r.Intn(len(words))]...)
	}
	return b[:n]
}

// Builds before this codec used the package's Writer and Reader. They must read
// what we write, and we what they wrote.
func TestLZ4FrameIsReadByOlderBuilds(t *testing.T) {
	for _, n := range []int{200, 500, 1280, 9000, 65535, lz4BlockMax} {
		src := lz4Sample(n)
		frame, err := lz4AppendFrame(make([]byte, 0, n+64), src)
		if err != nil {
			t.Fatalf("%d bytes: %v", n, err)
		}
		if len(frame) >= n {
			t.Fatalf("%d bytes became %d", n, len(frame))
		}
		got, err := io.ReadAll(lz4.NewReader(bytes.NewReader(frame)))
		if err != nil || !bytes.Equal(got, src) {
			t.Fatalf("%d bytes: an older build reads %d bytes, %v", n, len(got), err)
		}
		if back, err := lz4ReadFrame(frame, n); err != nil || !bytes.Equal(back, src) {
			t.Fatalf("%d bytes: we read back %d bytes, %v", n, len(back), err)
		}
	}
}

func TestLZ4FrameOfOlderBuilds(t *testing.T) {
	noise := make([]byte, 1280)
	rand.New(rand.NewSource(1)).Read(noise)
	for _, src := range [][]byte{lz4Sample(64), lz4Sample(1280), lz4Sample(65535), noise} {
		for _, opt := range [][]lz4.Option{nil, {lz4.BlockChecksumOption(true)}, {lz4.SizeOption(uint64(len(src)))}, {lz4.BlockSizeOption(lz4.Block64Kb)}} {
			var b bytes.Buffer
			w := lz4.NewWriter(&b)
			if err := w.Apply(opt...); err != nil {
				t.Fatal(err)
			}
			w.Write(src)
			w.Close()
			got, err := lz4ReadFrame(b.Bytes(), len(src))
			if err != nil || !bytes.Equal(got, src) {
				t.Fatalf("%d bytes: %d, %v", len(src), len(got), err)
			}
			if _, err := lz4ReadFrame(b.Bytes(), len(src)-1); err == nil {
				t.Fatal("a frame holding more than announced was accepted")
			}
			if _, err := lz4ReadFrame(b.Bytes(), len(src)+1); err == nil {
				t.Fatal("a frame holding less than announced was accepted")
			}
		}
	}
}

// A peer can send anything inside a valid packet.
func TestLZ4FrameDamaged(t *testing.T) {
	src := lz4Sample(1280)
	frame, err := lz4AppendFrame(nil, src)
	if err == nil {
		t.Fatal("wrote past the buffer it was given")
	}
	frame, err = lz4AppendFrame(make([]byte, 0, 2048), src)
	if err != nil {
		t.Fatal(err)
	}
	for n := range frame {
		if _, err := lz4ReadFrame(frame[:n], len(src)); err == nil {
			t.Fatalf("accepted the first %d of %d bytes", n, len(frame))
		}
	}
	r := rand.New(rand.NewSource(2))
	for range 20000 {
		b := append([]byte(nil), frame...)
		for range 1 + r.Intn(4) {
			b[r.Intn(len(b))] = byte(r.Int())
		}
		lz4ReadFrame(b, len(src)) // must not panic
	}
	huge := append(append(append([]byte(nil), compressedTag[:]...), 0xff, 0xff, 0xff, 0xff), frame...)
	if _, err := decompressAndUnframe(huge); err == nil {
		t.Fatal("reserved 4 GB because a peer said so")
	}
}

// The reason for all this: no megabytes for a packet.
func TestCompressionNeedsLittleMemory(t *testing.T) {
	if bi, ok := debug.ReadBuildInfo(); ok && slices.Contains(bi.Settings, debug.BuildSetting{Key: "-race", Value: "true"}) {
		t.Skip("the race detector empties the buffer pools on purpose")
	}
	src, buf := lz4Sample(1280), make([]byte, 0, 4096)
	compressSkip.Store(0)
	r := testing.Benchmark(func(b *testing.B) {
		b.ReportAllocs()
		for range b.N {
			out, err := compressAndFrameTo(buf, src)
			if err != nil {
				b.Fatal(err)
			}
			if _, err := decompressAndUnframe(out); err != nil {
				b.Fatal(err)
			}
		}
	})
	if r.AllocedBytesPerOp() > 4096 {
		t.Fatalf("%d bytes allocated for a packet of %d", r.AllocedBytesPerOp(), len(src))
	}
}
