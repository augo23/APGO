package overlaymobile

// lz4frame.go reads and writes the LZ4 frames that packets are compressed into.
//
// Kept IDENTICAL (apart from the package line) between the desktop client and
// the mobile core.
//
// The lz4 package's Writer and Reader do the same job, but they are made for
// files: each reserves blocks of 4 MB, for a packet of at most 64 KB. On a phone
// that was 84% of all memory the core ever allocated. It pushed the tunnel
// towards the 50 MB at which iOS kills it, and every time the garbage collector
// had emptied the pools (which it does often, to stay small) the next packet
// zeroed another 4 to 12 MB. A packet always fits in ONE block, so the frame is
// written and read here, around the package's block functions.
//
// The format on the wire is the standard one, so older builds read our frames
// and we read theirs.

import (
	"encoding/binary"
	"errors"

	"github.com/pierrec/lz4/v4"
)

const (
	lz4Magic = 0x184D2204
	// lz4BlockMax is the block size our header announces, and so the largest
	// payload we compress.
	lz4BlockMax = 64 << 10
	// lz4Raw in a block's length: it is stored as it is.
	lz4Raw = 1 << 31
	// lz4Overhead is what the frame adds to its block: header, block length and
	// end mark.
	lz4Overhead = 7 + 4 + 4
)

// lz4Header is the magic number, "version 1, independent blocks, no checksums"
// (the packet is authenticated anyway), "64 KB blocks", and their checksum.
var lz4Header = [7]byte{0x04, 0x22, 0x4D, 0x18, 0x60, 0x40, 0x82}

var (
	errLZ4NoGain = errors.New("compression not beneficial for this payload")
	errLZ4Frame  = errors.New("lz4: bad frame")
)

// lz4AppendFrame appends src to dst as one LZ4 frame, using dst's spare capacity
// only. It fails if the frame would not be smaller than src.
func lz4AppendFrame(dst, src []byte) ([]byte, error) {
	if len(src) <= lz4Overhead || len(src) > lz4BlockMax {
		return nil, errLZ4NoGain
	}
	at := len(dst) + len(lz4Header) + 4
	room := min(cap(dst)-4, at+len(src)-lz4Overhead)
	if room <= at {
		return nil, errLZ4NoGain
	}
	n, err := lz4.CompressBlock(src, dst[at:room], nil)
	if err != nil || n == 0 {
		return nil, errLZ4NoGain // it does not fit in less than src
	}
	copy(dst[len(dst):at], lz4Header[:])
	binary.LittleEndian.PutUint32(dst[at-4:at], uint32(n))
	dst = dst[:at+n]
	return append(dst, 0, 0, 0, 0), nil
}

// lz4ReadFrame returns what the frame holds, which must be exactly size bytes.
// Checksums are skipped: the packet it came in has been authenticated.
func lz4ReadFrame(frame []byte, size int) ([]byte, error) {
	if len(frame) < 7 || binary.LittleEndian.Uint32(frame) != lz4Magic || frame[4]>>6 != 1 {
		return nil, errLZ4Frame
	}
	flags := frame[4]
	blockSum := flags&(1<<4) != 0
	at := 7
	if flags&(1<<3) != 0 { // content size
		at += 8
	}
	if flags&1 != 0 { // dictionary: we never use one
		return nil, errLZ4Frame
	}
	out := make([]byte, size)
	n := 0
	for {
		if len(frame) < at+4 {
			return nil, errLZ4Frame
		}
		l := binary.LittleEndian.Uint32(frame[at:])
		at += 4
		if l == 0 {
			break
		}
		raw := l&lz4Raw != 0
		l &^= lz4Raw
		if uint64(l) > uint64(len(frame)-at) {
			return nil, errLZ4Frame
		}
		block := frame[at : at+int(l)]
		at += int(l)
		if blockSum {
			at += 4
		}
		if raw {
			if len(block) > size-n {
				return nil, errLZ4Frame
			}
			n += copy(out[n:], block)
			continue
		}
		if n > 0 && flags&(1<<5) == 0 {
			return nil, errLZ4Frame // needs the block before: no build sends that
		}
		m, err := lz4.UncompressBlock(block, out[n:])
		if err != nil {
			return nil, err
		}
		n += m
	}
	if n != size {
		return nil, errLZ4Frame
	}
	return out, nil
}
