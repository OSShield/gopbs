package chunker_test

import (
	"bytes"
	"fmt"
	"io"
	"math/bits"
	"math/rand"
	"testing"

	"github.com/osshield/gopbs/chunker"
)

// refChunker is the chunker as pbs-datastore's chunker.rs writes it: every
// byte goes through the hash and every position is asked whether it breaks.
// Chunker takes shortcuts (it hashes nothing it does not have to, and reads
// the leaving byte from the data); this is what it must still agree with.
type refChunker struct {
	h         uint32
	winFill   uint64
	chunkSize uint64
	min, max  uint64
	breakMask uint32
	breakMin  uint32
	window    [64]byte
}

func newRef(avg uint64) *refChunker {
	mask := uint32(avg*2 - 1)
	return &refChunker{min: avg >> 2, max: avg << 2, breakMask: mask, breakMin: mask - 2}
}

func (c *refChunker) scan(data []byte) int {
	pos := 0
	if c.winFill < 64 {
		n := int(64 - c.winFill)
		if n > len(data) {
			n = len(data)
		}
		for _, b := range data[:n] {
			c.window[c.winFill] = b
			c.h = bits.RotateLeft32(c.h, 1) ^ chunker.Table[b]
			c.winFill++
		}
		c.chunkSize += uint64(n)
		pos = n
		if c.winFill < 64 {
			return 0
		}
	}
	idx := c.chunkSize & 63
	for pos < len(data) {
		enter := data[pos]
		leave := c.window[idx]
		c.h = bits.RotateLeft32(c.h, 1) ^ chunker.Table[leave] ^ chunker.Table[enter]
		c.chunkSize++
		pos++
		c.window[idx] = enter
		if c.chunkSize >= c.max || (c.chunkSize >= c.min && c.h&c.breakMask >= c.breakMin) {
			c.h, c.winFill, c.chunkSize = 0, 0, 0
			return pos
		}
		idx = c.chunkSize & 63
	}
	return 0
}

func (c *refChunker) boundaries(data []byte) []int {
	var out []int
	abs := 0
	for {
		p := c.scan(data[abs:])
		if p == 0 {
			return out
		}
		abs += p
		out = append(out, abs)
	}
}

// Whatever the average and however the stream is cut into Scan calls, the
// boundaries are the reference's. Low-entropy data is in there for the runs
// of minimum-size and maximum-size chunks it produces.
func TestScanMatchesReference(t *testing.T) {
	rng := rand.New(rand.NewSource(7))
	inputs := map[string][]byte{
		"random": make([]byte, 3<<20),
		"zeros":  make([]byte, 1<<20),
		"biased": make([]byte, 2<<20),
		"short":  make([]byte, 300),
	}
	fill(11, inputs["random"])
	fill(12, inputs["short"])
	for i := range inputs["biased"] {
		inputs["biased"][i] = byte(rng.Intn(3))
	}

	for _, avg := range []uint64{256, 512, 4096, 64 << 10, 1 << 20} {
		for name, data := range inputs {
			want := newRef(avg).boundaries(data)
			// Segment sizes: all at once, a byte at a time around every
			// interesting length, and random.
			for _, seg := range []int{0, 1, 63, 64, 65, 127, 4096, -1} {
				if seg == 1 && len(data) > 1<<20 {
					continue
				}
				c, err := chunker.New(avg)
				if err != nil {
					t.Fatal(err)
				}
				var got []int
				abs := 0
				for abs < len(data) {
					n := len(data) - abs
					switch {
					case seg > 0 && seg < n:
						n = seg
					case seg < 0:
						n = 1 + rng.Intn(min(n, 3000))
					}
					part := data[abs : abs+n]
					for off := 0; off < len(part); {
						p := c.Scan(part[off:])
						if p == 0 {
							break
						}
						off += p
						got = append(got, abs+off)
					}
					abs += n
				}
				if fmt.Sprint(got) != fmt.Sprint(want) {
					t.Fatalf("avg=%d %s seg=%d: %d boundaries, reference has %d (first got %v, want %v)",
						avg, name, seg, len(got), len(want), head(got), head(want))
				}
			}
		}
	}
}

func head(v []int) []int {
	if len(v) > 6 {
		return v[:6]
	}
	return v
}

// trickle hands out a reader's bytes in reads of random size.
type trickle struct {
	r   io.Reader
	rng *rand.Rand
	max int
}

func (t *trickle) Read(p []byte) (int, error) {
	if n := 1 + t.rng.Intn(t.max); n < len(p) {
		p = p[:n]
	}
	return t.r.Read(p)
}

// Split cuts where the reference does and hands back the stream's bytes,
// whatever the reads look like; and a chunk is the consumer's own: writing
// to one, or appending to it, leaves the others alone.
func TestSplitMatchesReference(t *testing.T) {
	data := make([]byte, 5<<20)
	fill(21, data)
	for _, avg := range []uint64{256, 64 << 10, 1 << 20} {
		want := newRef(avg).boundaries(data)
		if n := want[len(want)-1]; n < len(data) {
			want = append(want, len(data))
		}
		for _, maxRead := range []int{1 << 30, 100, 70000} {
			var chunks [][]byte
			var ends []int
			r := &trickle{r: bytes.NewReader(data), rng: rand.New(rand.NewSource(3)), max: maxRead}
			for c, err := range chunker.Split(r, avg) {
				if err != nil {
					t.Fatal(err)
				}
				if int(c.Offset) != sum(ends) {
					t.Fatalf("avg=%d: chunk %d at offset %d, want %d", avg, len(ends), c.Offset, sum(ends))
				}
				chunks = append(chunks, c.Data)
				ends = append(ends, len(c.Data))
			}
			pos := 0
			for i := range ends {
				pos += ends[i]
				ends[i] = pos
			}
			if fmt.Sprint(ends) != fmt.Sprint(want) {
				t.Fatalf("avg=%d maxRead=%d: %d chunks, reference has %d", avg, maxRead, len(ends), len(want))
			}
			// Scribble over and append to every other chunk, then check the rest.
			for i := 0; i < len(chunks); i += 2 {
				for j := range chunks[i] {
					chunks[i][j] = 0xEE
				}
				chunks[i] = append(chunks[i], "overflow into the neighbour?"...)
			}
			start := 0
			for i, end := range ends {
				if i%2 == 1 && !bytes.Equal(chunks[i], data[start:end]) {
					t.Fatalf("avg=%d maxRead=%d: chunk %d changed under a neighbour's writes", avg, maxRead, i)
				}
				start = end
			}
		}
	}
}

func sum(lens []int) int {
	n := 0
	for _, l := range lens {
		n += l
	}
	return n
}

func BenchmarkSplit(b *testing.B) {
	data := make([]byte, 256<<20)
	fill(1, data)
	b.SetBytes(int64(len(data)))
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		for _, err := range chunker.Split(bytes.NewReader(data), 0) {
			if err != nil {
				b.Fatal(err)
			}
		}
	}
}
