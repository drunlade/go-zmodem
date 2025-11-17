package zmodem

import (
	"testing"
)

// TestHeaderByteOrder verifies that encoding and decoding headers preserves position values correctly
func TestHeaderByteOrder(t *testing.T) {
	testCases := []struct {
		name string
		pos  uint32
	}{
		{"zero", 0},
		{"small", 0x23},
		{"medium", 0x1234},
		{"large", 0x12345678},
		{"max", 0xFFFFFFFF},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			// Test binary encoding/decoding
			h := Header{Kind: ZRPOS, UseCRC32: false}
			h.SetP(tc.pos)

			// Encode and decode binary
			encoded := h.EncodeBinary()
			decoded, _, ok := DecodeBinary(encoded)
			if !ok {
				t.Fatalf("Failed to decode binary header")
			}
			if decoded.P() != tc.pos {
				t.Errorf("Binary: expected position %d (0x%08X), got %d (0x%08X)", tc.pos, tc.pos, decoded.P(), decoded.P())
				t.Errorf("  Original F: [%02X %02X %02X %02X]", h.F[0], h.F[1], h.F[2], h.F[3])
				t.Errorf("  Decoded F:  [%02X %02X %02X %02X]", decoded.F[0], decoded.F[1], decoded.F[2], decoded.F[3])
			}

			// Test hex encoding/decoding
			encodedHex := h.EncodeHex()
			decodedHex, _, ok := DecodeHex(encodedHex)
			if !ok {
				t.Fatalf("Failed to decode hex header")
			}
			if decodedHex.P() != tc.pos {
				t.Errorf("Hex: expected position %d (0x%08X), got %d (0x%08X)", tc.pos, tc.pos, decodedHex.P(), decodedHex.P())
				t.Errorf("  Original F: [%02X %02X %02X %02X]", h.F[0], h.F[1], h.F[2], h.F[3])
				t.Errorf("  Decoded F:  [%02X %02X %02X %02X]", decodedHex.F[0], decodedHex.F[1], decodedHex.F[2], decodedHex.F[3])
			}
		})
	}
}

// TestHeaderByteOrderWithCRC32 tests with CRC32 mode
func TestHeaderByteOrderWithCRC32(t *testing.T) {
	pos := uint32(0x12345678)
	h := Header{Kind: ZRPOS, UseCRC32: true}
	h.SetP(pos)

	encoded := h.EncodeBinary()
	decoded, _, ok := DecodeBinary(encoded)
	if !ok {
		t.Fatalf("Failed to decode binary header with CRC32")
	}
	if decoded.P() != pos {
		t.Errorf("CRC32: expected position %d (0x%08X), got %d (0x%08X)", pos, pos, decoded.P(), decoded.P())
		t.Errorf("  Original F: [%02X %02X %02X %02X]", h.F[0], h.F[1], h.F[2], h.F[3])
		t.Errorf("  Decoded F:  [%02X %02X %02X %02X]", decoded.F[0], decoded.F[1], decoded.F[2], decoded.F[3])
	}
}

// TestZDLEEscapingSymmetry verifies that ZDLE encoding/decoding is symmetric
func TestZDLEEscapingSymmetry(t *testing.T) {
	testCases := [][]byte{
		{0x00, 0x01, 0x02, 0x10, 0x18, 0x7F, 0xFF},
		{0x18, 0x18, 0x18},             // Multiple ZDLE bytes
		{0x00, 0x01, 0x02, 0x03, 0x04}, // Control characters
		{0x80, 0x90, 0xA0, 0xB0, 0xC0}, // High bytes
	}

	for i, tc := range testCases {
		encoded := zdleEncode(tc)
		decoded := zdleDecode(encoded)

		if len(decoded) != len(tc) {
			t.Errorf("Case %d: length mismatch: expected %d, got %d", i, len(tc), len(decoded))
			continue
		}

		for j := range tc {
			if decoded[j] != tc[j] {
				t.Errorf("Case %d: byte %d mismatch: expected %02X, got %02X", i, j, tc[j], decoded[j])
			}
		}
	}
}
