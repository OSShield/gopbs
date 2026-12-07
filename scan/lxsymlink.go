package scan

import (
	"encoding/binary"
	"errors"
)

// reparseTagLxSymlink is IO_REPARSE_TAG_LX_SYMLINK: a symlink created by WSL
// (or by Windows tools that write Linux trees). Its target is a POSIX path.
const reparseTagLxSymlink = 0xA000001D

// parseLxSymlink extracts the target from a REPARSE_DATA_BUFFER holding an LX
// symlink: tag (4), data length (2), reserved (2), then the data: a version
// (4, always 2) followed by the target in UTF-8, not NUL-terminated.
func parseLxSymlink(buf []byte) (string, error) {
	if len(buf) < 8 || binary.LittleEndian.Uint32(buf) != reparseTagLxSymlink {
		return "", errors.New("not an LX symlink")
	}
	n := int(binary.LittleEndian.Uint16(buf[4:]))
	if n < 4 || 8+n > len(buf) {
		return "", errors.New("LX symlink: bad reparse data length")
	}
	data := buf[8 : 8+n]
	if v := binary.LittleEndian.Uint32(data); v != 2 {
		return "", errors.New("LX symlink: unknown version")
	}
	return string(data[4:]), nil
}
