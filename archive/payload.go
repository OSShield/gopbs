package archive

import (
	"errors"
	"fmt"
	"io"
	"os"
	"sync"
	"time"

	"github.com/osshield/gopbs/scan"
)

// payloadSource is the seam between the emitter and payload I/O. The
// synchronous source opens files inline; the async source hands out
// prefetched buffers from the worker pool. In both cases open happens
// at dispatch time and binds the payload size the archive commits to.
type payloadSource interface {
	open(n *scan.Node) (payload, error)
}

type payload interface {
	// Size is the bound byte count; the emitter writes it into the payload
	// header before copying content.
	Size() int64
	// Copy writes exactly Size bytes: short sources are zero-padded, long
	// ones truncated.
	Copy(w *countWriter) error
	// Warnings reports pad/truncate and torn-content events observed during
	// Copy.
	Warnings() []Warning
	Close() error
}

// openError is a payload that could not be opened (or fstat'ed) at bind
// time. Under Options.Scan.SkipOnError the entry is left out of the archive
// with a warning, like an entry the scan could not read; every other
// emission error stays fatal.
type openError struct{ err error }

func (e *openError) Error() string { return "archive: " + e.err.Error() }
func (e *openError) Unwrap() error { return e.err }

func isOpenError(err error) bool {
	var oe *openError
	return errors.As(err, &oe)
}

// StreamOpener is implemented by a KindStream reader that can fail to open
// (a remote object, say). Open is called before the node is written, so with
// Scan.SkipOnError an open failure skips the entry like an unopenable file.
type StreamOpener interface {
	Open() error
}

func openStream(n *scan.Node) error {
	if o, ok := n.Stream.(StreamOpener); ok {
		if err := o.Open(); err != nil {
			return &openError{err}
		}
	}
	return nil
}

type syncSource struct{}

func (syncSource) open(n *scan.Node) (payload, error) {
	if n.Kind == scan.KindStream {
		if err := openStream(n); err != nil {
			return nil, err
		}
		return &streamPayload{node: n}, nil
	}
	f, err := openFile(n.Path)
	if err != nil {
		return nil, &openError{err}
	}
	info, err := f.Stat() // fstat on the open fd: no path race
	if err != nil {
		f.Close()
		return nil, &openError{err}
	}
	return &filePayload{node: n, f: f, size: info.Size(), mtime: info.ModTime()}, nil
}

const copyChunk = 1 << 20

// copyBufs holds the synchronous source's copy buffers: one per file would
// have a tree of small files allocate (and the runtime clear) a megabyte for
// each of them.
var copyBufs = sync.Pool{New: func() any {
	buf := make([]byte, copyChunk)
	return &buf
}}

type filePayload struct {
	node  *scan.Node
	f     *os.File
	size  int64
	mtime time.Time
	warns []Warning
}

func (p *filePayload) Size() int64         { return p.size }
func (p *filePayload) Warnings() []Warning { return p.warns }
func (p *filePayload) Close() error        { return p.f.Close() }

func (p *filePayload) Copy(w *countWriter) error {
	written, err := copyExactly(w, p.f, p.size)
	if err != nil {
		return err
	}
	if written < p.size {
		// The file shrank mid-read; the remainder was zero-padded by
		// copyExactly and the mismatch is reported below.
		p.warns = append(p.warns, Warning{
			Kind: WarnSizeChanged, Path: p.node.Path, Bound: p.size, Actual: written,
		})
	}
	info, err := p.f.Stat()
	switch {
	case err != nil:
		p.warns = append(p.warns, Warning{Kind: WarnTorn, Path: p.node.Path, Err: err})
	case info.Size() != p.size || !info.ModTime().Equal(p.mtime):
		p.warns = append(p.warns, Warning{
			Kind: WarnTorn, Path: p.node.Path, Bound: p.size, Actual: info.Size(),
		})
	}
	return nil
}

type streamPayload struct {
	node  *scan.Node
	warns []Warning
}

func (p *streamPayload) Size() int64         { return p.node.Stat.Size }
func (p *streamPayload) Warnings() []Warning { return p.warns }
func (p *streamPayload) Close() error        { return nil }

func (p *streamPayload) Copy(w *countWriter) error {
	size := p.node.Stat.Size
	written, err := copyExactly(w, p.node.Stream, size)
	if err != nil {
		return err
	}
	if written < size {
		p.warns = append(p.warns, Warning{
			Kind: WarnSizeChanged, Path: p.node.Name, Bound: size, Actual: written,
		})
		return nil
	}
	// Probe one byte past the declared size to detect (and report) a
	// truncated over-long stream. The excess is not consumed further.
	var probe [1]byte
	if n, _ := io.ReadFull(p.node.Stream, probe[:]); n > 0 {
		p.warns = append(p.warns, Warning{
			Kind: WarnSizeChanged, Path: p.node.Name, Bound: size, Actual: size + 1,
		})
	}
	return nil
}

// copyExactly writes exactly size bytes to w: up to size bytes from r, then
// zero padding if r ends early. Returns how many bytes actually came from r.
// Read errors other than EOF abort the archive (they are I/O failures, not
// size races).
func copyExactly(w *countWriter, r io.Reader, size int64) (int64, error) {
	if size <= 0 {
		return 0, nil
	}
	bufp := copyBufs.Get().(*[]byte)
	defer copyBufs.Put(bufp)
	buf := *bufp
	var fromSource int64
	for fromSource < size {
		want := size - fromSource
		if want > copyChunk {
			want = copyChunk
		}
		n, err := r.Read(buf[:want])
		if n > 0 {
			if werr := w.write(buf[:n]); werr != nil {
				return fromSource, werr
			}
			fromSource += int64(n)
		}
		if err == io.EOF {
			break
		}
		if err != nil {
			return fromSource, fmt.Errorf("archive: reading payload: %w", err)
		}
	}
	// Zero-fill whatever the source did not deliver.
	for pad := size - fromSource; pad > 0; {
		n := pad
		if n > copyChunk {
			n = copyChunk
		}
		clear(buf[:n])
		if err := w.write(buf[:n]); err != nil {
			return fromSource, err
		}
		pad -= n
	}
	return fromSource, nil
}
