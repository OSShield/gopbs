package scan

import "testing"

func TestParseLxSymlink(t *testing.T) {
	// fsutil reparsepoint query on a WSL "bin -> usr/bin" link
	buf := []byte{0x1d, 0x00, 0x00, 0xa0, 0x0b, 0x00, 0x00, 0x00,
		0x02, 0x00, 0x00, 0x00, 'u', 's', 'r', '/', 'b', 'i', 'n'}
	if got, err := parseLxSymlink(buf); err != nil || got != "usr/bin" {
		t.Fatalf("got %q, %v", got, err)
	}
	if _, err := parseLxSymlink(buf[:12]); err == nil {
		t.Fatal("truncated buffer accepted")
	}
	other := append([]byte{0x0c, 0x00, 0x00, 0xa0}, buf[4:]...)
	if _, err := parseLxSymlink(other); err == nil {
		t.Fatal("NTFS symlink tag accepted as LX")
	}
}
