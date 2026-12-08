package chunker

import (
	"fmt"
	"io"
	"iter"
	"math/bits"
)

// DefaultAvg is the chunk size target Proxmox Backup Server uses.
const DefaultAvg = 4 << 20

// windowSize is the rolling-hash window (fixed by the format).
const windowSize = 64

// Chunker is the buzhash content-defined chunker used by Proxmox Backup
// Server (a port of pbs-datastore's chunker.rs). Boundaries depend only on
// content, so a changed byte resynchronizes within roughly one window.
//
// Chunks are cut between min (avg/4) and max (avg*4): below min no boundary
// is considered, above max one is forced, in between a boundary falls where
// hash & (2*avg-1) lands in the top three values — matching the reference
// implementation bit for bit.
type Chunker struct {
	h         uint32
	winFill   uint64 // bytes of the window filled for the current chunk
	chunkSize uint64
	min, max  uint64
	skip      uint64 // leading bytes of a chunk that are not hashed
	breakMask uint32
	breakMin  uint32
	window    [windowSize]byte
}

// New returns a Chunker with the given average chunk size; 0 means
// DefaultAvg (4 MiB). The average must be a power of two of at least 4×the
// window (the break mask arithmetic depends on it).
func New(avg uint64) (*Chunker, error) {
	if avg == 0 {
		avg = DefaultAvg
	}
	if avg&(avg-1) != 0 || avg < 4*windowSize {
		return nil, fmt.Errorf("chunker: average %d must be a power of two >= %d", avg, 4*windowSize)
	}
	mask := uint32(avg*2 - 1)
	minSize := avg >> 2
	// No boundary is considered below min, and the hash that decides one
	// depends only on the window before it, so a chunk's first bytes need
	// no hashing: the window is filled from just far enough ahead of min
	// for the first hash looked at to be the one at min. (A minimum of one
	// window keeps the reference's quirk of first looking one byte later.)
	var skip uint64
	if minSize > windowSize+1 {
		skip = minSize - windowSize - 1
	}
	return &Chunker{
		min:       minSize,
		max:       avg << 2,
		skip:      skip,
		breakMask: mask,
		breakMin:  mask - 2,
	}, nil
}

// Reset discards the current chunk state.
func (c *Chunker) Reset() {
	c.h, c.winFill, c.chunkSize = 0, 0, 0
}

// Scan consumes data and returns the position just past the next chunk
// boundary, or 0 if data ends without one. State carries across calls, so a
// stream may be fed in arbitrary segments; after a non-zero return, continue
// scanning from that position.
func (c *Chunker) Scan(data []byte) int {
	pos := 0

	if c.chunkSize < c.skip {
		n := c.skip - c.chunkSize
		if n > uint64(len(data)) {
			n = uint64(len(data))
		}
		c.chunkSize += n
		pos = int(n)
		if c.chunkSize < c.skip {
			return 0
		}
	}

	// Fill the window; no boundary can occur here. A byte's place in the
	// window is its position in the chunk modulo the window size.
	if c.winFill < windowSize {
		n := int(windowSize - c.winFill)
		if n > len(data)-pos {
			n = len(data) - pos
		}
		for _, b := range data[pos : pos+n] {
			c.window[c.chunkSize&(windowSize-1)] = b
			c.h = bits.RotateLeft32(c.h, 1) ^ table[b]
			c.chunkSize++
		}
		c.winFill += uint64(n)
		pos += n
		if c.winFill < windowSize {
			return 0
		}
	}

	// From here on the chunk is at least min long, so a boundary is wherever
	// the hash says, or at max.
	end := len(data)
	forced := false
	if room := c.max - c.chunkSize; uint64(end-pos) >= room {
		end, forced = pos+int(room), true
	}
	start := pos
	h, mask, breakMin := c.h, c.breakMask, c.breakMin

	// The byte leaving the window comes out of the window for the first
	// windowful of this call, and straight out of data after that.
	idx := int(c.chunkSize & (windowSize - 1))
	ringEnd := end
	if ringEnd > start+windowSize {
		ringEnd = start + windowSize
	}
	for ; pos < ringEnd; pos++ {
		enter := data[pos]
		h = bits.RotateLeft32(h, 1) ^ table[c.window[idx]] ^ table[enter]
		c.window[idx] = enter
		idx = (idx + 1) & (windowSize - 1)
		if h&mask >= breakMin {
			c.Reset()
			return pos + 1
		}
	}
	for ; pos < end; pos++ {
		h = bits.RotateLeft32(h, 1) ^ table[data[pos-windowSize]] ^ table[data[pos]]
		if h&mask >= breakMin {
			c.Reset()
			return pos + 1
		}
	}
	if forced {
		c.Reset()
		return end
	}

	c.h = h
	c.chunkSize += uint64(end - start)
	if end-start > windowSize {
		// The second loop left the window behind: put the last windowful in.
		base := c.chunkSize - windowSize
		for i, b := range data[end-windowSize : end] {
			c.window[(base+uint64(i))&(windowSize-1)] = b
		}
	}
	return 0
}

// Chunk is one content-defined chunk of a stream.
type Chunk struct {
	// Data is the consumer's to keep and to change. Successive chunks may be
	// cut from one buffer, so appending to it copies.
	Data   []byte
	Offset uint64 // start offset within the stream
}

// Split reads r to EOF and yields its content-defined chunks in order. The
// final chunk may be shorter than the minimum. A read error is yielded as
// the last element with a zero Chunk.
func Split(r io.Reader, avg uint64) iter.Seq2[Chunk, error] {
	return func(yield func(Chunk, error) bool) {
		c, err := New(avg)
		if err != nil {
			yield(Chunk{}, err)
			return
		}

		// Chunks are cut out of the buffer the stream is read into: nothing is
		// copied but the unfinished tail of a buffer that has run out of room.
		avgSize := int(c.min << 2)
		bufSize := avgSize
		if bufSize < 1<<20 {
			bufSize = 1 << 20
		}
		var (
			buf    = make([]byte, 0, bufSize)
			start  int // where the unfinished chunk begins in buf
			offset uint64
		)
		for {
			scanned := len(buf)
			n, err := r.Read(buf[scanned:cap(buf)])
			buf = buf[:scanned+n]
			for scanned < len(buf) {
				pos := c.Scan(buf[scanned:])
				if pos == 0 {
					break
				}
				scanned += pos
				if !yield(Chunk{Data: buf[start:scanned:scanned], Offset: offset}, nil) {
					return
				}
				offset += uint64(scanned - start)
				start = scanned
			}
			if err == io.EOF {
				break
			}
			if err != nil {
				yield(Chunk{}, fmt.Errorf("chunker: %w", err))
				return
			}
			// Out of room, or with too little left behind a finished chunk for
			// another to be likely to fit: carry the tail over to a new buffer,
			// twice the size if the tail is all there was.
			if room := cap(buf) - len(buf); room == 0 || (start > 0 && room < avgSize) {
				tail := buf[start:]
				size := bufSize
				if size < 2*len(tail) {
					size = 2 * len(tail)
				}
				buf = append(make([]byte, 0, size), tail...)
				start = 0
			}
		}
		if len(buf) > start {
			yield(Chunk{Data: buf[start:len(buf):len(buf)], Offset: offset}, nil)
		}
	}
}
