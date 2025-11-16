package zmodem

// Functions related to filtering and scanning ZModem packets.

// DetectHeader tries to detect a ZModem header (binary or hex) at the start of b.
// Returns the parsed header, bytes consumed, and true on success.
func DetectHeader(b []byte) (Header, int, bool) {
	if h, n, ok := DecodeBinary(b); ok {
		return h, n, true
	}
	if h, n, ok := DecodeHex(b); ok {
		return h, n, true
	}
	var empty Header
	return empty, 0, false
}

// ScanForHeader scans b for the first occurrence of a ZModem header sequence start and
// attempts to parse it. If found, returns header, start index in b, consumed length from start,
// and true. Otherwise returns false.
func ScanForHeader(b []byte) (Header, int, int, bool) {
	for i := 0; i < len(b); i++ {
		if b[i] == ZPAD {
			if h, n, ok := DetectHeader(b[i:]); ok {
				return h, i, n, true
			}
		}
	}
	var empty Header
	return empty, 0, 0, false
}
