package zmodem

import (
	"testing"
)

// TestSubpacketRoundtrip verifies that we can encode and decode subpackets correctly
func TestSubpacketRoundtrip(t *testing.T) {
	testCases := []struct {
		name      string
		data      []byte
		endMarker byte
		use32     bool
	}{
		{
			name:      "simple_ascii_zcrcw_crc16",
			data:      []byte("Hello World!"),
			endMarker: ZCRCW,
			use32:     false,
		},
		{
			name:      "with_nulls_zcrcq_crc16",
			data:      []byte("Test\x00Data\x00Here"),
			endMarker: ZCRCQ,
			use32:     false,
		},
		{
			name:      "with_control_chars_zcrcg_crc16",
			data:      []byte("Line1\nLine2\rLine3\x18Test"),
			endMarker: ZCRCG,
			use32:     false,
		},
		{
			name:      "binary_data_zcrcw_crc32",
			data:      []byte{0x00, 0x01, 0x02, 0x18, 0x7F, 0xFF, 0xFE},
			endMarker: ZCRCW,
			use32:     true,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			// Encode
			raw := append([]byte{}, tc.data...)
			raw = append(raw, tc.endMarker)

			var out []byte
			out = append(out, zdleEncode(tc.data)...)
			out = append(out, ZDLE, tc.endMarker)

		var expectedCRC uint32
		if tc.use32 {
			c := crc32z(raw)
			expectedCRC = c
			// CRC32 is sent in little-endian order (LSB first), ZDLE-encoded
			crc := []byte{byte(c), byte(c >> 8), byte(c >> 16), byte(c >> 24)}
			out = append(out, zdleEncode(crc)...)
		} else {
			c := crc16(raw)
			expectedCRC = uint32(c)
			// CRC16 is ZDLE-encoded per spec
			crc := []byte{byte(c >> 8), byte(c)}
			out = append(out, zdleEncode(crc)...)
		}

			t.Logf("Original data: % X", tc.data)
			t.Logf("Encoded packet: % X", out)
			t.Logf("Expected CRC: 0x%04X", expectedCRC)

		// Decode
		decoded, endMarker, consumed, ok := ParseSubpacket(out, tc.use32)
			if !ok {
				t.Fatalf("Failed to parse subpacket")
			}

			if consumed != len(out) {
				t.Errorf("Consumed %d bytes, expected %d", consumed, len(out))
			}

			if endMarker != tc.endMarker {
				t.Errorf("Got end marker 0x%02X, expected 0x%02X", endMarker, tc.endMarker)
			}

			if len(decoded) != len(tc.data) {
				t.Errorf("Decoded length %d, expected %d", len(decoded), len(tc.data))
			}

			for i := range tc.data {
				if i >= len(decoded) {
					break
				}
				if decoded[i] != tc.data[i] {
					t.Errorf("Byte %d: got 0x%02X, expected 0x%02X", i, decoded[i], tc.data[i])
				}
			}
		})
	}
}

// TestZFileMetadataFormat tests that ZFILE metadata is formatted correctly
func TestZFileMetadataFormat(t *testing.T) {
	// This is the actual metadata from the log
	meta := []byte("ZModem_Protocol.md\x0032450 1763291807 666 0 0\x00")

	t.Logf("Metadata: % X", meta)
	t.Logf("Metadata string: %q", meta)

	// Encode as subpacket with ZCRCW
	raw := append([]byte{}, meta...)
	raw = append(raw, ZCRCW)

	var out []byte
	out = append(out, zdleEncode(meta)...)
	out = append(out, ZDLE, ZCRCW)

	c := crc16(raw)
	// CRC is ZDLE-encoded per spec
	crc := []byte{byte(c >> 8), byte(c)}
	out = append(out, zdleEncode(crc)...)

	t.Logf("Encoded metadata: % X", out)
	t.Logf("CRC16: 0x%04X (%d)", c, c)

	// Try to decode it back
	decoded, endMarker, consumed, ok := ParseSubpacket(out, false)
	if !ok {
		t.Fatalf("Failed to parse metadata subpacket")
	}

	t.Logf("Decoded: % X", decoded)
	t.Logf("End marker: 0x%02X", endMarker)
	t.Logf("Consumed: %d", consumed)

	if endMarker != ZCRCW {
		t.Errorf("Expected ZCRCW (0x6B), got 0x%02X", endMarker)
	}

	if len(decoded) != len(meta) {
		t.Errorf("Decoded length %d, expected %d", len(decoded), len(meta))
	}

	for i := range meta {
		if i >= len(decoded) {
			break
		}
		if decoded[i] != meta[i] {
			t.Errorf("Byte %d: got 0x%02X, expected 0x%02X", i, decoded[i], meta[i])
		}
	}
}
