package archive

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"runtime"
	"sort"
	"sync"
	"time"

	"github.com/osshield/gopbs/pxar"
	"github.com/osshield/gopbs/reuse"
	"github.com/osshield/gopbs/scan"
)

// WarnKind classifies non-fatal generation events.
type WarnKind int

const (
	// WarnSkipped: an entry could not be scanned and was omitted
	// (scan.Options.SkipOnError).
	WarnSkipped WarnKind = iota
	// WarnSizeChanged: a payload yielded a different byte count than its
	// bound size and was padded or truncated to keep the archive valid.
	WarnSizeChanged
	// WarnTorn: a file's size or mtime changed while its content was being
	// read; the archived bytes may interleave old and new content.
	WarnTorn
	// WarnBadPattern: a .pxarexclude line failed to parse and was ignored
	// (scan.Options.PxarExcludeFiles). Path is the .pxarexclude file, Err a
	// *scan.PatternError.
	WarnBadPattern
)

// Warning is a non-fatal event surfaced during generation.
type Warning struct {
	Kind   WarnKind
	Path   string
	Err    error // WarnSkipped: the scan error
	Bound  int64 // WarnSizeChanged: the size the archive committed to
	Actual int64 // WarnSizeChanged: the byte count the source yielded
}

// Options configures an Archive.
type Options struct {
	// Name is the archive name; it becomes the virtual root directory's name
	// when more than one root is added. Required in that case.
	Name string
	// Workers is the payload-read parallelism: 0 = GOMAXPROCS, 1 = fully
	// synchronous generation. Both modes produce byte-identical output.
	Workers int
	// Buffer is the reorder-buffer memory budget in bytes (async mode);
	// 0 = 64 MiB.
	Buffer int64
	// OnWarn receives non-fatal events; nil discards them.
	OnWarn func(Warning)
	// Scan carries scanner policy (SkipOnError, custom reader, quota
	// lookups) and the exclusion rules: Scan.Exclude patterns are recorded
	// in the archive the way proxmox-backup-client records its --exclude
	// options (a .pxarexclude-cli file emitted last in the v1 root, the v2
	// prelude record), Scan.PxarExcludeFiles honours .pxarexclude files, and
	// Scan.Filter is a free-form veto that leaves no trace in the archive.
	// The .pxarexclude-cli file is a 0600 regular file owned by the
	// process's real uid/gid with mtime 0, exactly as upstream writes it.
	// Its OnWarn field is ignored; scan warnings arrive at OnWarn above as
	// WarnSkipped (or WarnBadPattern for unparsable .pxarexclude lines).
	Scan scan.Options

	// Previous enables metadata change detection for GenerateV2: regular
	// files whose metadata and size match the previous snapshot are not
	// read; the payload stream references the previous snapshot's chunks
	// instead. The payload stream is then framed (see package reuse) and
	// must be uploaded with pbs.UploadPXARv2, which understands the framing.
	// nil reads everything.
	Previous *Previous
	// PaddingThreshold bounds the share of reused chunk bytes that belong
	// to files not in the new archive; 0 = DefaultPaddingThreshold.
	PaddingThreshold float64
}

// pxarExcludeCLIName is the name of the synthetic root file carrying the
// exclude patterns in v1 archives. The official client drops any real root
// entry of that name, patterns or not; so does gopbs (with a warning).
const pxarExcludeCLIName = ".pxarexclude-cli"

var errReservedName = errors.New("archive: " + pxarExcludeCLIName + " is reserved for the exclude pattern list")

type rootKind int

const (
	addDir rootKind = iota
	addFile
)

type addition struct {
	kind rootKind
	path string
	// as is the entry's name in the archive: its child name under the
	// virtual root and the prefix used for hardlink target resolution.
	as string
}

// Archive accumulates roots and generates PXAR streams. Not safe for
// concurrent use; scanning happens at generation time, so the filesystem
// state that matters is the one at Generate, not at Add.
type Archive struct {
	opts    Options
	adds    []addition
	streams []*scan.Node
	trees   []*scan.Node
	// cliPatterns is the Options.Scan.Exclude list in .pxarexclude-cli line
	// form; nil when there are no patterns.
	cliPatterns []byte

	reuseStats ReuseStats
	// skipped lists the entries the last Generate* left out because they
	// could not be opened (Options.Scan.SkipOnError); GenerateCatalog omits them
	skipped skipSet
}

// ReuseStats reports the outcome of metadata change detection for the most
// recent GenerateV2 call (zero values when Options.Previous was nil).
func (a *Archive) ReuseStats() ReuseStats { return a.reuseStats }

// New returns an empty Archive.
func New(opts Options) (*Archive, error) {
	if opts.Workers < 0 {
		return nil, fmt.Errorf("archive: negative worker count %d", opts.Workers)
	}
	if opts.Buffer < 0 {
		return nil, fmt.Errorf("archive: negative buffer budget %d", opts.Buffer)
	}
	patterns, err := scan.ParsePatterns(opts.Scan.Exclude)
	if err != nil {
		return nil, fmt.Errorf("archive: %w", err)
	}
	a := &Archive{opts: opts}
	if len(patterns) > 0 {
		a.cliPatterns = []byte(patterns.String())
	}
	return a, nil
}

// AddDirectory queues a directory tree. A single queued directory becomes the
// archive root; any other combination is placed under a virtual root named
// Options.Name, where the directory appears under its own basename.
func (a *Archive) AddDirectory(path string) error {
	return a.AddDirectoryAs(path, baseName(path))
}

// AddDirectoryAs queues a directory tree like AddDirectory, but under the
// name as instead of the directory's basename. as must be a single path
// component: non-empty, not "." or "..", and free of '/' and NUL. Two
// queued roots may not share a name. When the directory is the archive's
// only root the PXAR root entry carries no name, so as only affects the
// multi-root layout.
func (a *Archive) AddDirectoryAs(path, as string) error {
	// A root that is a symlink to a directory is accepted and scanned through
	// the link (scan.Follower): shadow copies are exposed that way
	info, err := os.Stat(path)
	if err != nil {
		return fmt.Errorf("archive: %w", err)
	}
	if !info.IsDir() {
		return fmt.Errorf("archive: %s is not a directory", path)
	}
	if err := pxar.ValidateFilename(as); err != nil {
		return fmt.Errorf("archive: %w", err)
	}
	a.adds = append(a.adds, addition{addDir, path, as})
	return nil
}

// AddDirectories queues several directory trees.
func (a *Archive) AddDirectories(paths []string) error {
	for _, p := range paths {
		if err := a.AddDirectory(p); err != nil {
			return err
		}
	}
	return nil
}

// AddDirectoriesAs queues several directory trees, each under the name it
// maps to (path -> as). Entries are processed in sorted path order so the
// first error reported is deterministic; on error, paths sorting before the
// failing one have already been queued.
func (a *Archive) AddDirectoriesAs(paths map[string]string) error {
	sorted := make([]string, 0, len(paths))
	for p := range paths {
		sorted = append(sorted, p)
	}
	sort.Strings(sorted)
	for _, p := range sorted {
		if err := a.AddDirectoryAs(p, paths[p]); err != nil {
			return err
		}
	}
	return nil
}

// AddFile queues a single non-directory entry, placed under the virtual root.
func (a *Archive) AddFile(path string) error {
	info, err := os.Lstat(path)
	if err != nil {
		return fmt.Errorf("archive: %w", err)
	}
	if info.IsDir() {
		return fmt.Errorf("archive: %s is a directory (use AddDirectory)", path)
	}
	a.adds = append(a.adds, addition{addFile, path, baseName(path)})
	return nil
}

// AddFiles queues several non-directory entries.
func (a *Archive) AddFiles(paths []string) error {
	for _, p := range paths {
		if err := a.AddFile(p); err != nil {
			return err
		}
	}
	return nil
}

// AddStream queues a virtual file backed by r. size must be declared up
// front; if r yields a different byte count the output is padded or truncated
// to exactly size bytes and a WarnSizeChanged warning is issued. The reader
// is consumed during generation, so an Archive with streams generates once.
func (a *Archive) AddStream(name string, size int64, r io.Reader) error {
	n, err := scan.StreamNode(name, size, r)
	if err != nil {
		return fmt.Errorf("archive: %w", err)
	}
	a.streams = append(a.streams, n)
	return nil
}

// AddTree queues a virtual directory tree the caller built: KindDirectory
// nodes with KindStream leaves (scan.StreamNode, or nodes with Stat filled in
// by the caller — mode, uid/gid, mtime and the declared size are what the
// archive records, and what metadata change detection compares against the
// previous snapshot). Children are sorted into archive order; names must be
// unique within a directory. A single tree and nothing else is the archive
// root (its own name is not recorded); otherwise it appears under the virtual
// root with root.Name. Scan options (exclusions, filters) do not apply: the
// caller decides what the tree contains. Readers are consumed during
// generation, so an Archive with a tree generates once.
func (a *Archive) AddTree(root *scan.Node) error {
	if root == nil || root.Kind != scan.KindDirectory {
		return errors.New("archive: AddTree needs a directory node")
	}
	if err := validateTree(root, root.Name); err != nil {
		return fmt.Errorf("archive: %w", err)
	}
	a.trees = append(a.trees, root)
	return nil
}

func validateTree(n *scan.Node, path string) error {
	switch n.Kind {
	case scan.KindDirectory:
		if n.Stat.Mode&scan.ModeTypeMask != scan.ModeDir {
			n.Stat.Mode = scan.ModeDir | n.Stat.Mode&^scan.ModeTypeMask
		}
		sort.Slice(n.Children, func(i, j int) bool { return n.Children[i].Name < n.Children[j].Name })
		for i, c := range n.Children {
			if err := pxar.ValidateFilename(c.Name); err != nil {
				return err
			}
			if i > 0 && c.Name == n.Children[i-1].Name {
				return fmt.Errorf("duplicate name %q in %s", c.Name, path)
			}
			if err := validateTree(c, path+"/"+c.Name); err != nil {
				return err
			}
		}
	case scan.KindStream:
		if n.Stream == nil {
			return fmt.Errorf("stream %s has no reader", path)
		}
		if n.Stat.Size < 0 {
			return fmt.Errorf("stream %s has negative size %d", path, n.Stat.Size)
		}
		if n.Stat.Mode&scan.ModeTypeMask != scan.ModeRegular {
			n.Stat.Mode = scan.ModeRegular | n.Stat.Mode&^scan.ModeTypeMask
		}
		if n.Stat.Nlink == 0 {
			n.Stat.Nlink = 1
		}
	default:
		return fmt.Errorf("%s: a virtual tree holds directories and streams only", path)
	}
	return nil
}

// buildTree scans the queued roots into a single node tree. v2 selects the
// split-format layout, which records exclude patterns in the prelude rather
// than as a .pxarexclude-cli root file.
func (a *Archive) buildTree(v2 bool) (*scan.Node, error) {
	root, err := a.scanRoots()
	if err != nil {
		return nil, err
	}
	root.Children = a.dropReserved(root.Children)
	if a.cliPatterns != nil && !v2 {
		// After the sorted children, so it is emitted last — upstream
		// appends it to the root listing after sorting.
		root.Children = append(root.Children, cliPatternNode(a.cliPatterns))
	}
	return root, nil
}

// dropReserved removes root children named .pxarexclude-cli, warning for
// each; the name belongs to the recorded pattern list.
func (a *Archive) dropReserved(children []*scan.Node) []*scan.Node {
	kept := children[:0]
	for _, c := range children {
		if c.Name == pxarExcludeCLIName {
			a.warn(Warning{Kind: WarnSkipped, Path: c.Path, Err: errReservedName})
			continue
		}
		kept = append(kept, c)
	}
	return kept
}

// cliPatternNode builds the synthetic .pxarexclude-cli file exactly as the
// official client does: a regular file, mode 0600, owned by the process's
// real uid/gid, mtime 0.
func cliPatternNode(content []byte) *scan.Node {
	n, err := scan.StreamNode(pxarExcludeCLIName, int64(len(content)), bytes.NewReader(content))
	if err != nil {
		panic(err) // the name is a valid constant
	}
	uid, gid := processIDs()
	n.Stat = scan.Stat{
		Mode:  scan.ModeRegular | 0o600,
		UID:   uid,
		GID:   gid,
		Size:  int64(len(content)),
		Nlink: 1,
	}
	return n
}

// scanRoots scans the queued roots into a single node tree.
func (a *Archive) scanRoots() (*scan.Node, error) {
	if len(a.adds) == 0 && len(a.streams) == 0 && len(a.trees) == 0 {
		return nil, errors.New("archive: nothing added")
	}

	scanOpts := a.opts.Scan
	scanOpts.OnWarn = func(w scan.Warning) {
		kind := WarnSkipped
		var pe *scan.PatternError
		if errors.As(w.Err, &pe) {
			kind = WarnBadPattern
		}
		a.warn(Warning{Kind: kind, Path: w.Path, Err: w.Err})
	}
	s, err := scan.NewScanner(scanOpts)
	if err != nil {
		return nil, err
	}

	// A single directory and nothing else: that directory is the root.
	if len(a.adds) == 1 && a.adds[0].kind == addDir && len(a.streams) == 0 && len(a.trees) == 0 {
		return s.ScanDirectory(a.adds[0].path, "")
	}
	// Likewise a single virtual tree
	if len(a.trees) == 1 && len(a.adds) == 0 && len(a.streams) == 0 {
		return a.trees[0], nil
	}

	if a.opts.Name == "" {
		return nil, errors.New("archive: Options.Name is required when the archive has multiple roots")
	}

	children := make([]*scan.Node, 0, len(a.adds)+len(a.streams)+len(a.trees))
	for _, add := range a.adds {
		var (
			n   *scan.Node
			err error
		)
		// The archive path prefix is the entry's archive name: its path
		// under the virtual root, used for hardlink target resolution.
		switch add.kind {
		case addDir:
			n, err = s.ScanDirectory(add.path, add.as)
		case addFile:
			n, err = s.ScanFile(add.path, add.as)
		}
		if err != nil {
			return nil, err
		}
		// The scanner names the node after its on-disk basename; the
		// archive name may differ (AddDirectoryAs).
		n.Name = add.as
		children = append(children, n)
	}
	children = append(children, a.streams...)
	children = append(children, a.trees...)

	root, err := scan.VirtualRoot(a.opts.Name, children)
	if err != nil {
		return nil, err
	}
	now := time.Now()
	root.Stat.MtimeSecs = now.Unix()
	root.Stat.MtimeNanos = uint32(now.Nanosecond())
	return root, nil
}

// GenerateV1 builds the node tree and returns the archive as a stream.
// Generation runs concurrently with consumption; errors surface from Read,
// and Close cancels generation.
func (a *Archive) GenerateV1(ctx context.Context) (io.ReadCloser, error) {
	root, err := a.buildTree(false)
	if err != nil {
		return nil, err
	}

	workers := a.opts.Workers
	if workers == 0 {
		workers = runtime.GOMAXPROCS(0)
	}

	a.skipped.reset()
	pr, pw := io.Pipe()
	go func() {
		genCtx, cancel := context.WithCancel(ctx)
		var src payloadSource = syncSource{}
		var async *asyncSource
		if workers > 1 {
			async = newAsyncSource(genCtx, collectPayloads(root, nil), workers, a.opts.Buffer, nil)
		}
		if async != nil {
			src = async
		}

		em := &emitter{
			w:        &countWriter{ctx: genCtx, w: pw},
			src:      src,
			warn:     a.warn,
			skipOpen: a.opts.Scan.SkipOnError,
			skipped:  &a.skipped,
		}
		err := em.run(root)
		cancel()
		if async != nil {
			async.wait()
		}
		pw.CloseWithError(err)
	}()
	return pr, nil
}

// EstimatedSizeV1 scans the queued roots and returns the archive size implied
// by scan-time metadata. An estimate: payload sizes are re-bound at emission,
// so files changed after the estimate shift the real total.
func (a *Archive) EstimatedSizeV1() (int64, error) {
	root, err := a.buildTree(false)
	if err != nil {
		return 0, err
	}
	return int64(estimateV1(root, true)), nil
}

// GenerateV2 builds the node tree and returns the split v2 archive as two
// streams: the metadata stream (.mpxar) and the payload stream (.ppxar).
// Both derive from one plan and are generated concurrently; the caller must
// consume them concurrently too (metadata progress can await payload dispatch
// progress, so draining one stream to the end before starting the other may
// stall) and close both. Errors surface from Read; closing a stream aborts
// that stream's generation.
func (a *Archive) GenerateV2(ctx context.Context) (meta, payload io.ReadCloser, err error) {
	root, err := a.buildTree(true)
	if err != nil {
		return nil, nil, err
	}

	workers := a.opts.Workers
	if workers == 0 {
		workers = runtime.GOMAXPROCS(0)
	}

	a.skipped.reset()
	genCtx, cancel := context.WithCancel(ctx)
	ledger := newRefLedger(genCtx.Done(), a.opts.Scan.SkipOnError)

	// The plan decides per file whether its content is read or referenced
	// from the previous snapshot; only read files enter the payload source
	nodes, paths := collectPayloadPaths(root, "", nil, nil)
	plan, payloads, stats := planReuse(nodes, paths, a.opts.Previous, a.opts.PaddingThreshold)
	a.reuseStats = stats
	var src payloadSource = syncSource{}
	var async *asyncSource
	if workers > 1 {
		// The dispatcher publishes sizes as it binds them, so the metadata
		// stream runs ahead of payload reads (bounded by the dispatch window).
		async = newAsyncSource(genCtx, payloads, workers, a.opts.Buffer, ledger.publish)
		src = async
	}

	metaR, metaW := io.Pipe()
	payR, payW := io.Pipe()

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		em := &emitter{
			w:        &countWriter{ctx: genCtx, w: metaW},
			warn:     a.warn,
			refs:     newRefReader(ledger, plan),
			prelude:  a.prelude(),
			skipOpen: a.opts.Scan.SkipOnError,
			skipped:  &a.skipped,
		}
		metaW.CloseWithError(em.run(root))
	}()
	go func() {
		defer wg.Done()
		var payOut io.Writer = payW
		var inject *reuse.Writer
		if a.opts.Previous != nil {
			inject = reuse.NewWriter(payW)
			payOut = inject
		}
		pe := &payloadEmitter{
			w:        &countWriter{ctx: genCtx, w: payOut},
			src:      src,
			warn:     a.warn,
			ledger:   ledger,
			publish:  async == nil,
			inject:   inject,
			skipOpen: a.opts.Scan.SkipOnError,
		}
		err := pe.run(plan)
		if err != nil {
			// Unblock the metadata emitter: refs it still awaits will never
			// be bound.
			ledger.fail(fmt.Errorf("archive: payload stream: %w", err))
		}
		payW.CloseWithError(err)
	}()
	go func() {
		wg.Wait()
		cancel()
		if async != nil {
			async.wait()
		}
	}()
	return metaR, payR, nil
}

// EstimatedSizeV2 scans the queued roots and returns the sizes of the two v2
// streams implied by scan-time metadata. Estimates, like EstimatedSizeV1.
func (a *Archive) EstimatedSizeV2() (meta, payload int64, err error) {
	root, err := a.buildTree(true)
	if err != nil {
		return 0, 0, err
	}
	m, p := estimateV2(root, true)
	if prelude := a.prelude(); prelude != nil {
		m += pxar.SizePrelude(prelude)
	}
	return int64(m), int64(p), nil
}

// prelude returns the v2 prelude body: the exclude patterns wrapped the
// way the official client serializes them, or nil when there are none.
func (a *Archive) prelude() []byte {
	if a.cliPatterns == nil {
		return nil
	}
	return preludeJSON(a.cliPatterns)
}

func (a *Archive) warn(w Warning) {
	if a.opts.OnWarn != nil {
		a.opts.OnWarn(w)
	}
}

func baseName(path string) string {
	// filepath.Base semantics without importing path/filepath twice over.
	if path == "" {
		return ""
	}
	for len(path) > 1 && path[len(path)-1] == '/' {
		path = path[:len(path)-1]
	}
	for i := len(path) - 1; i >= 0; i-- {
		if path[i] == '/' {
			return path[i+1:]
		}
	}
	return path
}
