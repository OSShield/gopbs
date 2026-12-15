# GoPBS API guide

This document describes the GoPBS librarys public API and how to use it.

We mainly explore the inner workings of the library, the examples are a better starting point for just regular usage of the library.

For more details, you can have a look at the godoc documentation: https://pkg.go.dev/github.com/osshield/gopbs

## Package map

```
gopbs        Backup() / Restore(): one call to back up a tree to PBS or restore it
├── archive  tree walking, planning + generation of pxar streams (v1, v2, catalog)
│   ├── scan     walk the filesystem tree(s) and capture metadata, sizes
│   ├── pxar     Encodes and decodes the PXAR archive stream for v1 and v2
│   └── catalog  .pcat1 catalog encoder/decoder
├── pbs      the PBS client: sessions, chunked+deduplicated index uploads, reading back
│   └── chunker  buzhash content-defined chunker (as used by PBS)
└── restore  writes decoded archives to disk (full or selected paths)
```

## Backup(): A full backup in one method call

```go
result, err := gopbs.Backup(ctx, gopbs.BackupOptions{
    Client:  pbs.Config{...},          // server, auth, datastore, workers
    Archive: archive.Options{...},     // name, generation workers, scan policy
    Ref:     pbs.SnapshotRef{...},     // type/id/time (defaults: host/hostname/now)
    Format:  gopbs.FormatV1,           // or FormatV2
    Paths:   []string{"/etc"},         // and/or Streams
})
```

Backup() scans, plans, generates, chunks, deduplicates against the previous
snapshot, uploads, writes the catalog (v1 or v2 depending on the settings) 
and commits the manifest. Fully streamed, no temporary files. 
`BackupResult` carries the resolved snapshot ref, per-index
`UploadStats`, and all warnings that happened along the way.

**Roots.** One directory in `Paths` becomes the archive root. Multiple directories, 
bare files, or `Streams` entries are placed under a virtual root directory named 
`Archive.Name` (required in that case).

**Streams** are virtual files backed by an `io.Reader` with a predeclared size,
the archive layout commits to the size up front, and a reader yielding a
different byte count is padded/truncated to it (with a warning). Readers are
consumed during the backup, so a `BackupOptions` with streams is good for one
call. **THIS MEANS THAT IF THE STREAM DATA SIZE INCREASES AFTER THE BACKUP OPTIONS ARE CREATED AND THE BACKUP HAS STARTED, THE BACKUP WILL NOT INCLUDE ALL OF THE DATA**

**Excluding entries.** Exclusions are configured on `Archive.Scan`:

- `Exclude` — patterns in `proxmox-backup-client --exclude` syntax, matched
  against archive-relative paths (under a virtual root, the roots' archive
  names are the first component). A leading `/` anchors the pattern to the
  archive root; otherwise it matches at any depth (`*.tmp` by basename,
  `foo/bar` any `…/foo/bar`). A trailing `/` matches directories only. `!`
  turns a pattern into a re-include. The body is an fnmatch-style glob:
  `*`, `?` and `[…]` never cross `/` (`[^…]` negates a class, `\` escapes),
  and `**` as a whole component matches any number of components (at least
  one at the end: `a/**` matches a's contents, not `a`). The **last**
  matching pattern wins; an excluded directory is not descended. Invalid
  patterns fail `archive.New` / `Backup` before any connection is made.
- `PxarExcludeFiles` — honour `.pxarexclude` files found in the tree, like
  the official client: one pattern per line, `#` comments, patterns scoped
  to that directory's subtree with anchored lines relative to the file's
  directory. Unparsable lines are reported as `WarnBadPattern` and ignored;
  the file itself is archived. Off by default — a library should not
  silently obey control files found inside the data it backs up.
- `Filter func(path, archivePath string, st scan.Stat) bool` — arbitrary
  logic (size, age, device boundaries); `false` omits the entry and its
  subtree. Runs after the patterns, so it can veto a re-include.
- `OnExclude` — audit hook receiving every omitted entry.

`Exclude` patterns are recorded in the archive exactly as the official
client records its `--exclude` options: v1 archives get a `.pxarexclude-cli`
file emitted last in the root (mode 0600, owned by the process uid/gid,
mtime 0, one pattern per line, also listed in the catalog), v2 archives
carry them in the prelude record (`{"exclude-patterns":"…"}`). A real root
entry named `.pxarexclude-cli` is dropped with a warning, as upstream does.
`.pxarexclude` contents and `Filter` decisions are never recorded. The
archive root itself is never excluded. Semantics were verified byte-for-byte
against `pxar create --exclude`; one deliberate divergence: the official
client ignores anchored lines in *subdirectory* `.pxarexclude` files (it
prefixes them with the directory path but then matches without the leading
slash), while gopbs honours them as documented.

**Formats.** `FormatV1` = single `.pxar` index plus a `.pcat1` catalog;
works everywhere. `FormatV2` = split `.mpxar`/`.ppxar` indexes, no catalog;
metadata-only changes leave the payload stream fully deduplicated, but
restoring requires proxmox-backup-client ≥ 3.2.

**Blobs.** `Blobs` uploads named metadata files alongside the archive,
stored in the snapshot and listed in the manifest, but not part of the
archive. Use them for backup metadata PBS has no native place for
(application state, retention hints, tool versions). Names get `.blob`
appended when missing (`index.json` is reserved for the manifest); contents
are zstd-compressed and can be downloaded through the UI or
`proxmox-backup-client restore <snapshot> <name>.blob <target>`. Blobs are
held in memory — bulk data belongs in the archive or a `Stream`.

**Progress.** `OnProgress` receives one call per committed chunk and a final
`Done` call per index, with `Total` filled from the size estimate. V2 uploads
run two indexes concurrently, so calls can arrive from two goroutines.

**Warnings vs errors.** I/O failures, protocol errors and scan failures
(without `SkipOnError`) abort the backup. Non-fatal events are reported as
`archive.Warning` values (collected in the result and via `OnWarn`):

- `WarnSkipped` — an entry was omitted: it could not be scanned, or a
  file could not be opened when its content was written (both under
  `scan.Options.SkipOnError`, like proxmox-backup-client skips files it
  cannot open; a hardlink to a skipped file goes too), or it is a Windows
  cloud placeholder whose content is not stored locally (unless
  `scan.Options.IncludeCloudPlaceholders`). Read errors after a file was
  opened still abort the backup.
- `WarnSizeChanged` — a payload yielded a different byte count than the
  committed size and was padded/truncated.
- `WarnTorn` — a file's size or mtime changed *while* its content was read;
  the archived bytes may interleave old and new content.
- `WarnBadPattern` — a `.pxarexclude` line failed to parse and was ignored
  (`Err` is a `*scan.PatternError`, `Path` the file).

## Archive generation without a server

```go
a, _ := archive.New(archive.Options{Name: "root", Workers: 0})
a.AddDirectory("/etc")               // also: AddDirectoryAs(path, as), AddFile, AddStream, plural forms
stream, _ := a.GenerateV1(ctx)       // io.ReadCloser; Close aborts generation
```

- Scanning happens at generation time, not when the data is added with Add*()
- `Workers: 1` is fully synchronous; any other value reads payloads in
  parallel and reassembles them in the right order. Output is byte-identical
  in both modes, we test for this.
- A stream reader that implements `archive.StreamOpener` gets `Open()` called
  just before its entry is written. A failure skips it like an unopenable file
  under `SkipOnError`; otherwise it fails the archive. A read error after
  `Open` always fails it.
- `GenerateV2` returns two streams that must be consumed **concurrently**
  (metadata emission can await payload dispatch progress) and both closed.
- `GenerateCatalog` produces the matching `.pcat1` for the V1 format;
  `CatalogEntryName` the index name the catalog references.
- `EstimatedSizeV1`/`EstimatedSizeV2` return exact sizes for unchanged trees
  (payload sizes can vary at packing time, so concurrent modification shifts the
  real total).

Late offset binding is what makes generation safe on a live filesystem: the
plan fixes structure and order only; each payload's size is bound by
open+fstat when its read is dispatched, and goodbye-table/hardlink offsets
are computed from actually-emitted positions. This is still not 100%, you 
should always back up a snapshot or VSS shadow copy of a live filesystem.

## The PBS client on its own

```go
client, _ := pbs.NewClient(pbs.Config{...})
sess, _ := client.StartBackup(ctx, pbs.SnapshotRef{Type: "host", ID: "myhost"})
defer sess.Abort()                       // no-op after a successful Finish

stats, _ := sess.UploadPXARv1(ctx, "root.pxar", anyReader)
stats, _ = sess.UploadCatalog(ctx, catalogReader)
// v2: sess.UploadPXARv2(ctx, "root", metaReader, payloadReader)
err := sess.Finish(ctx)
```

- One session = one snapshot = one HTTP/2 connection.
- The `Upload*` helpers chunk, hash, compress and upload with
  `Config.Workers` concurrency, deduplicating against the previous snapshot
  (`/previous` is fetched automatically; its absence is the normal
  first-backup case) and across everything uploaded in the session.
- Index and blob methods are safe for concurrent use; `Finish`/`Abort` are
  not and must come last (preferrably a well-placed `defer`)
- For custom flows the following primitives are exported:
  `CreateDynamicIndex`, `UploadDynamicChunk`, `AppendDynamicIndex`,
  `CloseDynamicIndex`, `UploadBlob`, `DownloadPrevious`,
  `ParseDynamicIndex`, `SplitIndexNames`, `BlobEncoder`, `DecodeBlob`,
  `ChunkDigest`.

### Encryption

```go
info, _ := pbs.LoadKeyFile(keyJSON, []byte("passphrase")) // proxmox key.json
cfg := pbs.Config{
    // ...
    Crypt: info.CryptConfig(pbs.CryptModeEncrypt),
}
```

- `Config.Crypt` enables client-side encryption, fully compatible with
  `proxmox-backup-client`: AES-256-GCM chunks and blobs, keyed chunk digests
  (dedup keeps working per key, including against snapshots the official
  client wrote with the same key), and a signed manifest carrying the key
  fingerprint. `CryptModeSignOnly` uploads plaintext but still signs the
  manifest. A nil `Crypt` is the plaintext "none" mode.
- Key management: `GenerateEncryptionKey` (fresh random key),
  `LoadKeyFile`/`CreateKeyFile` (proxmox `key.json`, scrypt- or
  PBKDF2-protected or plain; created files should be written with mode
  0600), `KeyInfo.CryptConfig` to plug a loaded key in.
- `CryptConfig.MasterPublicKey` (RSA PEM) makes every backup include
  `rsa-encrypted.key.blob` — the encryption key wrapped for the master-key
  holder, so data survives a lost key file. Requires encrypt mode.
- Low-level users: `UploadDynamicChunk`'s digest must be
  `sess.ChunkDigest(plain)`, which applies the mode's digest rule.
- The reader (below) decrypts and verifies with the same `Config.Crypt`.


### Arbitrary streams

`sess.UploadStream(ctx, "data.db", r)` chunks, deduplicates and uploads any
byte stream (a database file, a tar stream) into `data.db.didx`, exactly
like `UploadPXARv1` but without implying pxar. The official client writes
such an index raw only to stdout, and needs the full name:
`proxmox-backup-client restore <snapshot> data.db.didx - > data.db`.
`UploadStats.NewBytes` is the plain size of the chunks the session really
sent; compare it with `Size` to see what deduplication saved.

### Reading snapshots

```go
snaps, _ := client.ListSnapshots(ctx, "host", "myhost") // newest first
r, _ := client.StartReader(ctx, snaps[0].Ref)
defer r.Close()

manifest, _ := r.Manifest(ctx)                  // files, crypt modes, sizes
meta, _ := r.DownloadBlob(ctx, "app-meta.json") // ".blob" appended
rc, _ := r.OpenDynamicIndex(ctx, "data.db")     // ".didx" appended
defer rc.Close()
io.Copy(out, rc)
```

- `ListSnapshots` uses the regular API, so the token needs `Datastore.Audit`
  or `Datastore.Backup`. The configured `Namespace` applies.
- `StartReader` needs the exact snapshot time; there is no "latest" default.
- Everything is verified: with `Config.Crypt` set, `Manifest` refuses a
  snapshot written with another key or with a bad signature; blobs and
  indexes are checked against the manifest; every chunk's digest is checked.
  An error at any point is returned from `Read`, never a silent `io.EOF`.
- `OpenDynamicIndex` fetches up to `Config.Workers` chunks in parallel and
  delivers them in order; memory is roughly `Workers × ChunkSizeAvg`.
- `OpenDynamicIndexAt` gives random access instead: an `*IndexFile`
  (`io.ReaderAt` + `Size`) that fetches chunks when a read first touches
  them, verifies them the same way, and keeps recent ones in a small cache
  (concurrent reads of one chunk share the download). Sequential reads are
  read ahead with a window that grows by one chunk per consecutive step, up
  to `Config.Workers`, so a v2 full restore streams nearly as fast as v1
  while a lookup or small file fetches at most a chunk extra. It is what
  `pxar.OpenV1`/`OpenV2` need to browse or extract single files from a
  remote archive without downloading all of it:

  ```go
  idx, _ := r.OpenDynamicIndexAt(ctx, "root.pxar")
  fsys, _ := pxar.OpenV1(idx, idx.Size()) // v2: OpenV2(meta, meta.Size(), payload)
  data, _ := fs.ReadFile(fsys, "etc/hostname")
  ```
- The reader returns the raw stream of an index: a `.pxar.didx` comes back
  as the pxar byte stream; decode it with `pxar.NewReaderV1` (below).
- `DecodeBlob` decodes a framed blob or chunk on its own.
- Test errors with `errors.Is`: `pbs.ErrAuth` (401/403, the text never
  carries credentials), `pbs.ErrNotFound` (unknown snapshot or file),
  `pbs.ErrFingerprint` (the pinned certificate did not match).
- `Config.DialSession` is not used by `StartReader`: the dialer cannot tell
  a reader session from a backup session.

### Master-key recovery

A backup made with `Crypt.MasterPublicKey` carries its encryption key
wrapped for the master key (`rsa-encrypted.key.blob`). With the key file
lost, the master private key gets it back:

```go
master, _ := pbs.LoadMasterKey(pemData, passphrase) // create-master-key's PKCS#8 file
info, _ := r.RecoverKey(ctx, master)                // r: session of a client without Crypt
cfg.Crypt = info.CryptConfig(pbs.CryptModeEncrypt)  // reopen with the key: now verified
```

- `LoadMasterKey` reads the passphrase-protected file `proxmox-backup-client
  key create-master-key` writes (PKCS#8, PBES2: PBKDF2 + AES-CBC) and
  unencrypted `PRIVATE KEY` / `RSA PRIVATE KEY` PEM.
- Nothing read before the key is known can be verified; the manifest
  signature, which covers the wrapped key, is checked once the session is
  reopened with the recovered key. `gopbs.Restore` and `gopbs.OpenSnapshot`
  do this when given `MasterKey`.
- `RecoverKey(wrapped, master)` decrypts a wrapped key obtained otherwise;
  the result is interchangeable with `key import-with-master-key`.

### Sessions through a proxy or tunnel

`pbs.Config.DialSession` replaces the client's own TLS dial and HTTP/1.1
`101 Switching Protocols` handshake. `StartBackup` calls it once per session
and uses the returned `net.Conn` directly as the HTTP/2 transport, so the peer
must already have completed the upgrade — typically a proxy that authenticates
the client its own way, adds the PBS API token, opens the session against the
real server and then pipes bytes. `BaseURL`, `Auth` and `Datastore` may be
omitted in that configuration:

```go
client, err := pbs.NewClient(pbs.Config{
    DialSession: func(ctx context.Context, ref pbs.SnapshotRef) (net.Conn, error) {
        return tunnel.Open(ctx, ref) // returns the upgraded connection
    },
})
```

`gopbs.Backup` honours the setting through `BackupOptions.Client`.

## Restore(): a full or selective restore in one method call

```go
res, err := gopbs.Restore(ctx, gopbs.RestoreOptions{
    Client:  cfg,                               // Crypt for encrypted backups, or:
    MasterKey: master,                          // recover the key from the snapshot
    Ref:     pbs.SnapshotRef{ID: "myhost"},     // zero Time: newest snapshot
    Archive: "root",                            // as given to Backup; v1/v2 detected
    Target:  "/srv/restore",                    // missing or empty
    Paths:   []string{"etc/nginx"},             // optional: only these subtrees
    Restore: restore.Options{OnWarn: logWarn},  // Overwrite, OnWarn, Writer
})
```

- A full restore streams the archive once (`OpenDynamicIndex`, `Workers`
  chunks in flight); a v2 payload stream is read by random access. With
  `Paths`, entries are found through the goodbye tables and only their
  chunks are fetched; parents are created plain and hardlinks become
  copies.
- The target must be missing or empty unless `Restore.Overwrite`, which
  replaces files and symlinks in the way (a symlink is removed, never
  followed) and merges into existing directories.
- Metadata is best-effort: on Linux owners, permissions (setuid/setgid/
  sticky), xattrs, POSIX ACLs, file capabilities, devices, fifos and
  nanosecond mtimes; directories' metadata is applied last. Whatever the
  process cannot apply (ownership without root, devices) is a
  `restore.Warning` in `RestoreResult.Warnings`, not an error. On Windows:
  content, directories, symlinks (with the privilege), hardlinks, the
  read-only bit and mtimes; names Windows cannot represent are skipped with
  a warning.
- `gopbs.OpenSnapshot` opens a reader session with the same defaults
  (newest snapshot, hostname, master-key recovery); `gopbs.OpenArchive`
  returns an archive as a `*pxar.FS`; `gopbs.Browse` returns the tree as
  `*catalog.Entry` without reading file contents, from the `.pcat1` catalog
  for v1 (one small download) or the v2 metadata stream.
- The `restore` package works without a server: `restore.Extract(ctx,
  pxar.NewReaderV1(f), dir, opts)` restores a local `.pxar` file, and
  `restore.ExtractPaths` selected paths of a `pxar.FS`. Its
  `MetadataWriter` is the platform seam, like scan's `MetadataReader`.

## Lower layers

- **`chunker`**: `Split(r, avg)` iterates content-defined chunks;
  `Chunker.Scan` is the incremental form. Boundaries match what PBS-Client produces bit for bit.
- **`pxar`**: append-style record encoders (`AppendEntry`, `AppendGoodbye`,
  …) with matching `Size*` functions, `Hash` (goodbye-table SipHash) and
  `ValidateFilename`. `NewReaderV1(r)` / `NewReaderV2(meta, payload)` decode
  an archive tar-style: `Next` returns each `*Node` (path, stat, xattrs,
  ACLs, fcaps, link targets, devices) in archive order, `Read` the current
  file's content. Input is treated as untrusted: names and hardlink targets
  must be plain relative paths, records are size-checked and bounded, and
  nesting is limited; the first error is sticky. A v2 `payload` may be nil
  for metadata-only reads.
  `OpenV1(r, size)` / `OpenV2(meta, metaSize, payload)` open an archive for
  random access as an `fs.FS` (also `ReadDirFS`, `StatFS`, `ReadLinkFS`):
  lookups follow the goodbye tables, so only the records on the way are
  read. `Open`/`Stat` follow symlinks inside the archive (absolute or
  escaping targets do not resolve), hardlinks resolve to their target, and
  `FileInfo.Sys()` is the `*pxar.Node`. Regular files implement `ReadAt`
  and `Seek`. Listing a v2 archive never touches the payload stream.
- **`catalog`**: `Writer` (streaming, bottom-up) and `Decode`.
- **`scan`**: `Scanner` walks trees into `Node`s; the `MetadataReader`
  interface is the platform seam (full implementation: Linux). `StreamNode`
  and `VirtualRoot` build virtual entries. `ParsePattern`/`PatternList`
  implement the exclude-pattern syntax (usable standalone, e.g. to validate
  user input or dry-run a pattern set with `PatternList.Match`).

## Concurrency and resource notes

- `Archive` is not safe for concurrent use; `pbs.Client` is.
- Async generation memory is bounded by `Archive.Options.Buffer`
  (reorder-buffer budget, default 64 MiB) plus the dispatch window of open
  file descriptors (`max(8, 2×workers)`).
- Upload memory is roughly `Workers × ChunkSizeAvg` of in-flight chunks.
- Everything takes a `context.Context`; cancellation aborts generation and
  uploads promptly, and abandoned generator streams must still be `Close`d
  to release their goroutines.

## Metadata change detection (v2)

A v2 backup can skip reading files whose metadata did not change since the
previous snapshot, like `proxmox-backup-client --change-detection-mode
metadata`:

1. Keep the previous snapshot's **metadata stream** (tee the `meta` reader of
   `GenerateV2` into a file when uploading) and the `Entries` of both
   `UploadStats` returned by `UploadPXARv2`.
2. At the next backup, after `StartBackup`, call
   `sess.PreviousIndex(ctx, "<base>.mpxar.didx")` and compare its digests with
   the stored metadata entries: equal digests prove the local copy is the
   server's previous metadata stream. Then fetch
   `sess.PreviousIndex(ctx, "<base>.ppxar.didx")` — this also registers its
   chunks as known to the session.
3. `archive.LoadPrevious(metaCopy, payloadEntries)` indexes the copy;
   set `archive.Options.Previous` and generate with `GenerateV2`.
4. Upload with `UploadPXARv2` as usual. The payload stream is now *framed*
   (package `reuse`): runs of unchanged files are not read, the uploader
   appends the previous chunks covering them to the new index instead.

A regular file is unchanged when its size and its complete encoded metadata
(mode, owner, mtime, xattrs, ACLs, fcaps, quota id) equal the previous
entry's. Consecutive unchanged files form a run; the previous chunks covering
the run are reused when the boundary chunks carry at most
`Options.PaddingThreshold` (default 10 %) of bytes belonging to other files —
otherwise the run is read and chunked again. `Archive.ReuseStats()` (and
`BackupResult.Reuse`) report files and bytes reused, bytes injected including
padding, and rejected runs.

Payload references of a reused archive are no longer contiguous (the padding
inside injected chunks is unreferenced), which every PBS tool tolerates: the
metadata stream addresses payload records by absolute offset.

## Windows

`scan.DefaultReader` exists on Windows too (`scan/windows.go`). It records
directories, regular files, symbolic links and junctions with synthesised
POSIX modes (0755 / 0644, 0444 for read-only files, 0777 for links), uid/gid
0, the NTFS last-write time, and hardlink identity from the volume serial and
file index. Extended attributes, ACLs (security descriptors), alternate data
streams and quota ids are not archived. Link targets are recorded with
forward slashes. Paths are opened in extended-length form, so trees deeper
than MAX_PATH work. Reading a live volume hits locked files; take a VSS
shadow copy and point the archive roots at it (the scanner needs no special
support: a shadow copy exposed through a directory symlink is an ordinary
tree).

