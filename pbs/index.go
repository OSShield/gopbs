package pbs

import (
	"bytes"
	"encoding/binary"
	"fmt"
)

// didxMagic identifies a dynamic index file; the header is a fixed 4096
// bytes, followed by 40-byte records of LE u64 end-offset + sha256 digest.
var didxMagic = [8]byte{28, 145, 78, 165, 25, 186, 179, 205}

const (
	didxHeaderSize = 4096
	didxRecordSize = 40
)

// IndexEntry is one dynamic-index record.
type IndexEntry struct {
	EndOffset uint64
	Digest    [32]byte
}

// ParseDynamicIndex decodes a raw .didx file (as returned by
// DownloadPrevious) with full length validation — the reference client
// panics on short bodies and mis-slices trailing bytes.
func ParseDynamicIndex(data []byte) ([]IndexEntry, error) {
	if len(data) < didxHeaderSize {
		return nil, fmt.Errorf("pbs: dynamic index truncated: %d bytes", len(data))
	}
	if !bytes.Equal(data[:8], didxMagic[:]) {
		return nil, fmt.Errorf("pbs: bad dynamic index magic %x", data[:8])
	}
	records := data[didxHeaderSize:]
	if len(records)%didxRecordSize != 0 {
		return nil, fmt.Errorf("pbs: dynamic index records truncated: %d trailing bytes",
			len(records)%didxRecordSize)
	}

	entries := make([]IndexEntry, 0, len(records)/didxRecordSize)
	for i := 0; i < len(records); i += didxRecordSize {
		var e IndexEntry
		e.EndOffset = binary.LittleEndian.Uint64(records[i:])
		copy(e.Digest[:], records[i+8:i+didxRecordSize])
		entries = append(entries, e)
	}
	return entries, nil
}

// fidxMagic identifies a fixed index file (a VM disk image): a 4096-byte
// header with the image size at offset 64 and the chunk size at 72, then
// one sha256 digest per chunk.
var fidxMagic = [8]byte{47, 127, 65, 237, 145, 253, 15, 205}

// ParseFixedIndex decodes a raw .fidx file into the same entries a dynamic
// index yields: every chunk is chunk-size bytes except the last.
func ParseFixedIndex(data []byte) ([]IndexEntry, error) {
	if len(data) < didxHeaderSize {
		return nil, fmt.Errorf("pbs: fixed index truncated: %d bytes", len(data))
	}
	if !bytes.Equal(data[:8], fidxMagic[:]) {
		return nil, fmt.Errorf("pbs: bad fixed index magic %x", data[:8])
	}
	size := binary.LittleEndian.Uint64(data[64:])
	chunk := binary.LittleEndian.Uint64(data[72:])
	if chunk == 0 {
		return nil, fmt.Errorf("pbs: fixed index has chunk size 0")
	}
	records := data[didxHeaderSize:]
	if len(records)%32 != 0 {
		return nil, fmt.Errorf("pbs: fixed index records truncated: %d trailing bytes", len(records)%32)
	}
	n := uint64(len(records) / 32)
	if want := (size + chunk - 1) / chunk; n != want {
		return nil, fmt.Errorf("pbs: fixed index has %d chunks, %d bytes in %d-byte chunks need %d", n, size, chunk, want)
	}
	entries := make([]IndexEntry, 0, n)
	for i := uint64(0); i < n; i++ {
		e := IndexEntry{EndOffset: min((i+1)*chunk, size)}
		copy(e.Digest[:], records[i*32:])
		entries = append(entries, e)
	}
	return entries, nil
}
