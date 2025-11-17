package zmodem

// Frame and header encoding/decoding helpers for ZModem.

import (
	"encoding/hex"
)

// Header represents a ZModem header fields.
type Header struct {
	Kind     byte    // frame type (e.g., ZFILE, ZDATA, ...)
	F        [4]byte // F3/P0, F2/P1, F1/P2, F0/P3 (protocol sends in this order)
	UseCRC32 bool    // if true, header should be encoded with 32-bit CRC when using binary
}

// P returns the little-endian 32-bit position represented by F fields.
func (h *Header) P() uint32 {
	// P0 is F3, least significant
	return uint32(h.F[0]) | uint32(h.F[1])<<8 | uint32(h.F[2])<<16 | uint32(h.F[3])<<24
}

// SetP sets F bytes from a little-endian position.
func (h *Header) SetP(pos uint32) {
	h.F[0] = byte(pos)
	h.F[1] = byte(pos >> 8)
	h.F[2] = byte(pos >> 16)
	h.F[3] = byte(pos >> 24)
}

// EncodeBinary encodes the header in binary format (ZBIN or ZBIN32) with ZDLE escaping and CRC.
func (h *Header) EncodeBinary() []byte {
	hdr := []byte{ZPAD, ZDLE}
	if h.UseCRC32 {
		hdr = append(hdr, ZBIN32)
	} else {
		hdr = append(hdr, ZBIN)
	}
	// type + F bytes
	body := []byte{h.Kind, h.F[0], h.F[1], h.F[2], h.F[3]}
	// CRC over type and F bytes
	if h.UseCRC32 {
		c := crc32z(body)
		// ZDLE-encode body and crc
		hdr = append(hdr, zdleEncode(body)...)
		// CRC32 is sent in little-endian order (LSB first)
		crc := []byte{byte(c), byte(c >> 8), byte(c >> 16), byte(c >> 24)}
		hdr = append(hdr, zdleEncode(crc)...)
	} else {
		c := crc16(body)
		hdr = append(hdr, zdleEncode(body)...)
		crc := []byte{byte(c >> 8), byte(c)}
		hdr = append(hdr, zdleEncode(crc)...)
	}
	return hdr
}

// EncodeHex encodes the header in hex format (ZHEX) with 16-bit CRC and CR/LF/XON.
func (h *Header) EncodeHex() []byte {
	out := []byte{ZPAD, ZPAD, ZDLE, ZHEX}
	bytes := []byte{h.Kind, h.F[0], h.F[1], h.F[2], h.F[3]}
	// hex-encode type and fields
	buf := make([]byte, len(bytes)*2)
	hex.Encode(buf, bytes)
	out = append(out, buf...)
	// compute CRC16 of original bytes
	c := crc16(bytes)
	crcHex := make([]byte, 4)
	hex.Encode(crcHex, []byte{byte(c >> 8), byte(c)})
	out = append(out, crcHex...)
	// trailer CR LF XON
	out = append(out, 0x0D, 0x0A, 0x11)
	return out
}

// DecodeBinary attempts to parse a binary header (ZBIN or ZBIN32) from input.
// It returns the header and the number of bytes consumed, or zero if not a binary header.
// Handles both ZDLE-encoded format (our implementation, rz) and raw format (sz).
func DecodeBinary(in []byte) (Header, int, bool) {
	var h Header
	if len(in) < 3 || in[0] != ZPAD || in[1] != ZDLE {
		return h, 0, false
	}
	mode := in[2]
	if mode != ZBIN && mode != ZBIN32 {
		return h, 0, false
	}
	use32 := mode == ZBIN32
	need := 5
	crcBytes := 2
	if use32 {
		crcBytes = 4
	}

	// Try ZDLE-encoded format first (our encoding, rz compatibility)
	data := zdleDecode(in[3:])
	if len(data) >= need+crcBytes {
		body := data[:need]
		crcPart := data[need : need+crcBytes]
		// verify CRC
		var crcMatch bool
		if use32 {
			calc := crc32z(body)
			got := uint32(crcPart[0]) | uint32(crcPart[1])<<8 | uint32(crcPart[2])<<16 | uint32(crcPart[3])<<24
			crcMatch = calc == got
		} else {
			calc := crc16(body)
			got := uint16(crcPart[0])<<8 | uint16(crcPart[1])
			crcMatch = calc == got
		}
		if crcMatch {
			h.Kind = body[0]
			copy(h.F[:], body[1:5])
			h.UseCRC32 = use32
			// Compute consumed bytes by re-encoding
			consumed := 3 + len(zdleEncode(body)) + len(zdleEncode(crcPart))
			return h, consumed, true
		}
	}

	// Try raw format (sz sends this way)
	if len(in) < 3+need+crcBytes {
		return h, 0, false
	}
	body := in[3 : 3+need]
	crcPart := in[3+need : 3+need+crcBytes]
	// verify CRC
	if use32 {
		calc := crc32z(body)
		got := uint32(crcPart[0]) | uint32(crcPart[1])<<8 | uint32(crcPart[2])<<16 | uint32(crcPart[3])<<24
		if calc != got {
			return h, 0, false
		}
	} else {
		calc := crc16(body)
		got := uint16(crcPart[0])<<8 | uint16(crcPart[1])
		if calc != got {
			return h, 0, false
		}
	}
	h.Kind = body[0]
	copy(h.F[:], body[1:5])
	h.UseCRC32 = use32
	// Consumed: prefix (3) + body (5) + crc (2 or 4)
	consumed := 3 + need + crcBytes
	return h, consumed, true
}

// DecodeHex attempts to parse a hex header; returns header and bytes consumed on success.
func DecodeHex(in []byte) (Header, int, bool) {
	var h Header
	if len(in) < 4 || !(in[0] == ZPAD && in[1] == ZPAD && in[2] == ZDLE && in[3] == ZHEX) {
		return h, 0, false
	}
	// After prefix: 5 bytes (type + 4 fields) => 10 hex chars, then CRC16 => 4 hex chars, then trailer
	// Trailer should be CR LF XON (3 bytes) but some implementations use CR XON (2 bytes)
	minLen := 4 + 10 + 4 + 2 // Require at least CR + one terminator
	if len(in) < minLen {
		return h, 0, false
	}
	bodyHex := in[4 : 4+10]
	body := make([]byte, 5)
	if _, err := hex.Decode(body, bodyHex); err != nil {
		return h, 0, false
	}
	crcHex := in[14:18]
	crcBytes := make([]byte, 2)
	if _, err := hex.Decode(crcBytes, crcHex); err != nil {
		return h, 0, false
	}
	// verify CRC16
	calc := crc16(body)
	got := uint16(crcBytes[0])<<8 | uint16(crcBytes[1])
	if calc != got {
		return h, 0, false
	}
	h.Kind = body[0]
	copy(h.F[:], body[1:5])
	// Consume trailer: could be CR LF XON (3 bytes) or CR XON (2 bytes)
	// Check for CR at position 18
	consumed := 4 + 10 + 4 // prefix + body + crc
	if len(in) > consumed && in[consumed] == 0x0D { // CR
		consumed++ // consume CR
		// Check for LF (optional)
		if len(in) > consumed && in[consumed] == 0x0A { // LF
			consumed++ // consume LF
		}
		// Check for XON (optional, could be other terminator)
		if len(in) > consumed && (in[consumed] == 0x11 || in[consumed] == 0x8A) { // XON
			consumed++ // consume XON
		}
	} else {
		// No CR found - consume minimum expected trailer
		consumed += 2
	}
	return h, consumed, true
}
