package archive

import (
	"fmt"
	"sync"

	"github.com/osshield/gopbs/pxar"
)

// refLedger coordinates the two v2 streams: whoever binds payload sizes (the
// async dispatcher, or the payload emitter in synchronous mode) publishes them
// in plan order, and the metadata emitter consumes them to render PAYLOAD_REF
// records. Publishing happens at size-binding time — open+fstat — so metadata
// emission awaits dispatch progress, never payload read completion.
type refLedger struct {
	mu      sync.Mutex
	cond    *sync.Cond
	entries []bindEntry
	err     error // terminal: a bind failure or a failed payload stream
	done    <-chan struct{}
	// skipOpen records open failures per entry instead of failing the
	// ledger (Options.Scan.SkipOnError): the file is left out of both streams
	skipOpen bool
}

// bindEntry is one payload's bound size, or the open error it is skipped for
type bindEntry struct {
	size int64
	err  error
}

func newRefLedger(done <-chan struct{}, skipOpen bool) *refLedger {
	l := &refLedger{done: done, skipOpen: skipOpen}
	l.cond = sync.NewCond(&l.mu)
	go func() {
		<-done
		l.cond.Broadcast()
	}()
	return l
}

// publish records the bound size of the next payload in plan order. A bind
// failure poisons the ledger (generation is aborting), except an open error
// under skipOpen, which only that entry carries.
func (l *refLedger) publish(size int64, err error) {
	l.mu.Lock()
	switch {
	case l.err != nil:
		// Already poisoned; whatever binds after the failure is void.
	case err != nil && !(l.skipOpen && isOpenError(err)):
		l.err = err
	default:
		l.entries = append(l.entries, bindEntry{size, err})
	}
	l.mu.Unlock()
	l.cond.Broadcast()
}

// fail poisons the ledger; blocked and future get calls return err.
func (l *refLedger) fail(err error) {
	l.mu.Lock()
	if l.err == nil {
		l.err = err
	}
	l.mu.Unlock()
	l.cond.Broadcast()
}

// get blocks until payload i's size is bound (or the ledger failed) and
// returns it, or the open error the payload is skipped for.
func (l *refLedger) get(i int) (int64, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	for len(l.entries) <= i && l.err == nil {
		select {
		case <-l.done:
			return 0, fmt.Errorf("archive: generation canceled")
		default:
		}
		l.cond.Wait()
	}
	if l.err != nil && len(l.entries) <= i {
		return 0, l.err
	}
	return l.entries[i].size, l.entries[i].err
}

// refReader hands the metadata emitter one PAYLOAD_REF per regular file in
// plan order. Read files derive their payload-stream offset from the bound
// sizes (the record starts where the previous one ended); reused files take
// their offset inside the span of previous chunks injected for their run.
type refReader struct {
	ledger *refLedger
	plan   []payloadPlan
	seq    int
	offset uint64 // next payload position in the payload stream
}

func newRefReader(l *refLedger, plan []payloadPlan) *refReader {
	return &refReader{ledger: l, plan: plan, offset: pxar.MarkerSize}
}

// next returns the payload-stream offset and size for the next regular
// file, blocking until a read file's size is bound.
func (r *refReader) next() (offset, size uint64, err error) {
	if r.seq >= len(r.plan) {
		return 0, 0, fmt.Errorf("archive: internal: more files emitted than planned")
	}
	p := r.plan[r.seq]
	r.seq++
	if p.reuse {
		offset = r.offset + p.rel
		if p.runEnd {
			r.offset += p.runTotal
		}
		return offset, p.size, nil
	}
	s, err := r.ledger.get(p.readSeq)
	if err != nil {
		return 0, 0, err // a skipped file takes no space in the payload stream
	}
	offset = r.offset
	r.offset += pxar.HeaderSize + uint64(s)
	return offset, uint64(s), nil
}
