package archive

import (
	"context"
	"fmt"
	"io"
	"strings"

	"github.com/osshield/gopbs/catalog"
	"github.com/osshield/gopbs/scan"
)

// CatalogEntryName returns the name the catalog's top-level entry carries:
// the archive's dynamic index name. It must match the name the pxar index is
// uploaded under, or PBS's snapshot browser resolves nothing. Options.Name
// may be a plain name ("root"), an archive name ("root.pxar"), or the full
// index name ("root.pxar.didx"); the suffix is completed as needed.
func (a *Archive) CatalogEntryName() string {
	name := a.opts.Name
	switch {
	case name == "":
		return "backup.pxar.didx"
	case strings.HasSuffix(name, ".didx"):
		return name
	case strings.HasSuffix(name, ".pxar"):
		return name + ".didx"
	}
	return name + ".pxar.didx"
}

// GenerateCatalog builds the node tree and returns the .pcat1 catalog as a
// stream. It uses scan-time metadata: sizes of files that change afterwards
// may differ from the archive's late-bound payload sizes (the catalog is a
// lookup aid, not the archive's source of truth). Entries the preceding
// GenerateV1 left out because they could not be opened are omitted.
func (a *Archive) GenerateCatalog(ctx context.Context) (io.ReadCloser, error) {
	root, err := a.buildTree(false)
	if err != nil {
		return nil, err
	}

	pr, pw := io.Pipe()
	go func() {
		pw.CloseWithError(writeCatalog(&countWriter{ctx: ctx, w: pw}, root, a.CatalogEntryName(), &a.skipped))
	}()
	return pr, nil
}

func writeCatalog(w io.Writer, root *scan.Node, entryName string, skipped *skipSet) error {
	cw, err := catalog.NewWriter(w)
	if err != nil {
		return err
	}
	if err := cw.StartDirectory(entryName); err != nil {
		return err
	}
	for _, child := range root.Children {
		if err := catalogNode(cw, child, child.Name, skipped); err != nil {
			return err
		}
	}
	if err := cw.EndDirectory(); err != nil {
		return err
	}
	return cw.Finish()
}

func catalogNode(cw *catalog.Writer, n *scan.Node, apath string, skipped *skipSet) error {
	if skipped.has(apath) {
		return nil
	}
	switch n.Kind {
	case scan.KindDirectory:
		if err := cw.StartDirectory(n.Name); err != nil {
			return err
		}
		for _, child := range n.Children {
			if err := catalogNode(cw, child, joinArchive(apath, child.Name), skipped); err != nil {
				return err
			}
		}
		return cw.EndDirectory()
	case scan.KindFile, scan.KindStream:
		return cw.AddFile(n.Name, uint64(n.Stat.Size), n.Stat.MtimeSecs)
	case scan.KindSymlink:
		return cw.AddSymlink(n.Name)
	case scan.KindHardlink:
		return cw.AddHardlink(n.Name)
	case scan.KindBlockDevice:
		return cw.AddBlockDevice(n.Name)
	case scan.KindCharDevice:
		return cw.AddCharDevice(n.Name)
	case scan.KindFifo:
		return cw.AddFifo(n.Name)
	case scan.KindSocket:
		return cw.AddSocket(n.Name)
	}
	return fmt.Errorf("archive: catalog: unsupported node kind %d for %q", n.Kind, n.Name)
}
