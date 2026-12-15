//go:build linux

package archive_test

import (
	"context"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"sync"
	"testing"

	"github.com/osshield/gopbs/archive"
	"github.com/osshield/gopbs/catalog"
	"github.com/osshield/gopbs/scan"
)

// A file that cannot be opened at emission time (it was fine at scan time) is
// left out whole with a warning under SkipOnError, like proxmox-backup-client
// does; a hardlink to it goes too. The rest of the archive, its goodbye tables
// (checked by the parser) and the v1 catalog stay consistent. Without
// SkipOnError the archive still fails.
func TestSkipUnopenableAtEmit(t *testing.T) {
	root := t.TempDir()
	for name, data := range map[string]string{"a.txt": "aaa", "b.txt": "bbb", "sub/c.txt": "ccc"} {
		p := filepath.Join(root, name)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(data), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Link(filepath.Join(root, "b.txt"), filepath.Join(root, "sub", "h.hard")); err != nil {
		t.Fatal(err)
	}
	defer archive.SetOpenFile(func(path string) (*os.File, error) {
		if filepath.Base(path) == "b.txt" {
			return nil, &fs.PathError{Op: "open", Path: path, Err: fs.ErrPermission}
		}
		return os.Open(path)
	})()

	newArchive := func(t *testing.T, workers int, skip bool) (*archive.Archive, func() []string) {
		var mu sync.Mutex
		var skipped []string
		a, err := archive.New(archive.Options{
			Workers: workers,
			Scan:    scan.Options{SkipOnError: skip},
			OnWarn: func(w archive.Warning) {
				if w.Kind == archive.WarnSkipped {
					mu.Lock()
					skipped = append(skipped, filepath.Base(w.Path))
					mu.Unlock()
				}
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		if err := a.AddDirectory(root); err != nil {
			t.Fatal(err)
		}
		return a, func() []string { sort.Strings(skipped); return skipped }
	}
	check := func(t *testing.T, dec interface{ find(string) bool }, skipped []string) {
		t.Helper()
		for _, p := range []string{"a.txt", "sub/c.txt"} {
			if !dec.find(p) {
				t.Errorf("%s missing", p)
			}
		}
		for _, p := range []string{"b.txt", "sub/h.hard"} {
			if dec.find(p) {
				t.Errorf("%s archived despite failing to open", p)
			}
		}
		if !slices.Equal(skipped, []string{"b.txt", "h.hard"}) {
			t.Errorf("skip warnings for %v, want [b.txt h.hard]", skipped)
		}
	}

	for _, workers := range []int{1, 4} {
		t.Run("v1", func(t *testing.T) {
			a, skipped := newArchive(t, workers, true)
			dec, err := parseArchive(generate(t, a))
			if err != nil {
				t.Fatal(err)
			}
			if c := dec.find("sub/c.txt"); c == nil || string(c.content) != "ccc" {
				t.Errorf("sub/c.txt content: %+v", c)
			}
			check(t, finder{dec}, skipped())

			rc, err := a.GenerateCatalog(context.Background())
			if err != nil {
				t.Fatal(err)
			}
			data, err := io.ReadAll(rc)
			rc.Close()
			if err != nil {
				t.Fatal(err)
			}
			cat, err := catalog.Decode(data)
			if err != nil {
				t.Fatal(err)
			}
			top := cat.Child("backup.pxar.didx")
			if top.Child("a.txt") == nil || top.Child("b.txt") != nil || top.Child("sub").Child("h.hard") != nil {
				t.Errorf("catalog lists skipped entries or lost kept ones: %+v", top.Children)
			}
		})
		t.Run("v2", func(t *testing.T) {
			a, skipped := newArchive(t, workers, true)
			dec, err := parseArchiveV2(generateV2(t, a))
			if err != nil {
				t.Fatal(err)
			}
			if c := dec.find("sub/c.txt"); c == nil || string(c.content) != "ccc" {
				t.Errorf("sub/c.txt content: %+v", c)
			}
			check(t, finder{dec}, skipped())
		})
		t.Run("fatal without SkipOnError", func(t *testing.T) {
			a, _ := newArchive(t, workers, false)
			rc, err := a.GenerateV1(context.Background())
			if err != nil {
				t.Fatal(err)
			}
			_, err = io.ReadAll(rc)
			rc.Close()
			if err == nil {
				t.Error("v1: unopenable file did not fail the archive")
			}
			meta, payload, err := a.GenerateV2(context.Background())
			if err != nil {
				t.Fatal(err)
			}
			go io.Copy(io.Discard, payload) //nolint:errcheck
			_, err = io.ReadAll(meta)
			meta.Close()
			payload.Close()
			if err == nil {
				t.Error("v2: unopenable file did not fail the archive")
			}
		})
	}
}

type finder struct{ n *decNode }

func (f finder) find(p string) bool { return f.n.find(p) != nil }

// failingStream is a stream whose source can't be opened (a remote object)
type failingStream struct{ io.Reader }

func (failingStream) Open() error { return fs.ErrPermission }

// A stream implementing StreamOpener whose Open fails is skipped like an
// unopenable file under SkipOnError.
func TestSkipUnopenableStream(t *testing.T) {
	for _, workers := range []int{1, 4} {
		for _, v2 := range []bool{false, true} {
			var skipped []string
			var mu sync.Mutex
			a, err := archive.New(archive.Options{
				Name:    "streams",
				Workers: workers,
				Scan:    scan.Options{SkipOnError: true},
				OnWarn: func(w archive.Warning) {
					if w.Kind == archive.WarnSkipped {
						mu.Lock()
						skipped = append(skipped, w.Path)
						mu.Unlock()
					}
				},
			})
			if err != nil {
				t.Fatal(err)
			}
			if err := a.AddStream("ok.txt", 2, strings.NewReader("ok")); err != nil {
				t.Fatal(err)
			}
			if err := a.AddStream("gone.txt", 3, failingStream{strings.NewReader("bad")}); err != nil {
				t.Fatal(err)
			}
			var dec *decNode
			if v2 {
				dec, err = parseArchiveV2(generateV2(t, a))
			} else {
				dec, err = parseArchive(generate(t, a))
			}
			if err != nil {
				t.Fatal(err)
			}
			if c := dec.find("ok.txt"); c == nil || string(c.content) != "ok" {
				t.Errorf("workers=%d v2=%v: ok.txt: %+v", workers, v2, c)
			}
			if dec.find("gone.txt") != nil {
				t.Errorf("workers=%d v2=%v: gone.txt archived despite failing to open", workers, v2)
			}
			if len(skipped) != 1 {
				t.Errorf("workers=%d v2=%v: skip warnings %v, want one", workers, v2, skipped)
			}
		}
	}
}
