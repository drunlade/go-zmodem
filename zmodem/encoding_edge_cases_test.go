package zmodem

import (
	"bytes"
	"io"
	"testing"
)

// TestZDLEEncodingEdgeCases tests ZDLE encoding with various problematic sequences
func TestZDLEEncodingEdgeCases(t *testing.T) {
	tests := []struct {
		name  string
		input []byte
		desc  string
	}{
		{
			name:  "multiple ZDLE bytes",
			input: []byte{0x18, 0x18, 0x18, 0x18, 0x18}, // 5 ZDLE bytes (could look like ZCAN)
			desc:  "Multiple ZDLE bytes that could be misinterpreted as ZCAN",
		},
		{
			name:  "ZDLE followed by control chars",
			input: []byte{0x18, 0x0D, 0x18, 0x0A}, // ZDLE CR ZDLE LF
			desc:  "ZDLE mixed with control characters",
		},
		{
			name:  "packet boundary with ZDLE at end",
			input: append(bytes.Repeat([]byte{'A'}, 1023), 0x18), // 1023 'A's + ZDLE
			desc:  "ZDLE at end of packet (1024 bytes)",
		},
		{
			name:  "alternating ZDLE and regular bytes",
			input: []byte{0x18, 'A', 0x18, 'B', 0x18, 'C'},
			desc:  "Alternating ZDLE and regular bytes",
		},
		{
			name:  "all control characters",
			input: []byte{0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x0D, 0x0A, 0x1F},
			desc:  "Various control characters",
		},
		{
			name:  "DEL character",
			input: []byte{'A', 0x7F, 'B', 0x7F, 'C'},
			desc:  "DEL characters mixed with regular bytes",
		},
		{
			name:  "high-bit characters",
			input: []byte{0x80, 0xFF, 0x90, 0x91, 0x93, 0x8D, 0x8A},
			desc:  "High-bit characters that some implementations escape",
		},
		{
			name:  "ZCRCQ marker value in data",
			input: []byte{'A', 0x6A, 'B', 0x6A, 'C'}, // 0x6A is ZCRCQ
			desc:  "Data containing ZCRCQ marker byte (should NOT be escaped)",
		},
		{
			name:  "ZCRCW marker value in data",
			input: []byte{'A', 0x6B, 'B', 0x6B, 'C'}, // 0x6B is ZCRCW
			desc:  "Data containing ZCRCW marker byte (should NOT be escaped)",
		},
		{
			name:  "sequence that looks like header start",
			input: []byte{'*', '*', 0x18, 'B'}, // **<ZDLE>B (binary header format)
			desc:  "Sequence that could look like binary header start",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Logf("Testing: %s", tt.desc)
			t.Logf("Input (%d bytes): % X", len(tt.input), tt.input)

			// Encode
			encoded := zdleEncode(tt.input)
			t.Logf("Encoded (%d bytes): % X", len(encoded), encoded)

			// Decode
			decoded := zdleDecode(encoded)
			t.Logf("Decoded (%d bytes): % X", len(decoded), decoded)

			// Verify round-trip
			if !bytes.Equal(tt.input, decoded) {
				t.Errorf("Round-trip failed!\nOriginal: % X\nDecoded:  % X", tt.input, decoded)
			}

			// Verify encoded data doesn't contain unescaped control characters or ZDLE
			for i, b := range encoded {
				if b == ZDLE {
					// ZDLE must be followed by an escaped byte
					if i+1 >= len(encoded) {
						t.Errorf("ZDLE at end of encoded data (position %d)", i)
					} else {
					// Next byte should be the escaped value
					next := encoded[i+1]
					original := next ^ 0x40
					// Check if this byte actually needs escaping:
					// - ZDLE itself (0x18)
					// - Control characters (< 0x20)
					// - DEL (0x7F)
					// - High-bit flow control: 0x8D, 0x90, 0x91, 0x93, 0xC0
					needsEscape := original == ZDLE || original < 0x20 || original == 0x7F ||
						original == 0x8D || original == 0x90 || original == 0x91 || original == 0x93 || original == 0xC0
					if !needsEscape {
						t.Errorf("ZDLE at position %d followed by %02X (original %02X) which should not need escaping",
							i, next, original)
					}
					}
				} else if b < 0x20 || b == 0x7F {
					t.Errorf("Unescaped control character or DEL at position %d: %02X", i, b)
				}
			}
		})
	}
}

// TestSubpacketFramingEdgeCases tests complete subpacket encoding with edge cases
func TestSubpacketFramingEdgeCases(t *testing.T) {
	tests := []struct {
		name string
		data []byte
		desc string
	}{
		{
			name: "data ending with byte that becomes ZDLE when escaped",
			data: append(bytes.Repeat([]byte{'A'}, 1023), 0x18),
			desc: "1024 bytes ending with ZDLE",
		},
		{
			name: "data with multiple control chars near end",
			data: append(bytes.Repeat([]byte{'A'}, 1018), []byte{0x0D, 0x0A, 0x00, 0x01, 0x18, 0x7F}...),
			desc: "1024 bytes with many escapable bytes at end",
		},
	}

	zm := &ZModem{
		config: DefaultConfig,
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Logf("Testing: %s", tt.desc)

			var buf bytes.Buffer
			var output io.Writer = &buf
			zm.sshOutput = &output

			// Encode subpacket with CRC16
			err := zm.writeSubpacket(tt.data, ZCRCQ, false)
			if err != nil {
				t.Fatalf("writeSubpacket failed: %v", err)
			}

			wire := buf.Bytes()
			t.Logf("Wire length: %d bytes (data=%d + overhead=%d)", len(wire), len(tt.data), len(wire)-len(tt.data))
			t.Logf("Wire first 80: % X", wire[:min(80, len(wire))])
			t.Logf("Wire last 20:  % X", wire[len(wire)-min(20, len(wire)):])

			// Verify wire format
			// Should end with: ZDLE + ZCRCQ + CRC (2-4 bytes depending on escaping)
			if len(wire) < len(tt.data)+4 {
				t.Errorf("Wire too short: got %d, expected at least %d", len(wire), len(tt.data)+4)
			}

			// Find the ZDLE + ZCRCQ terminator in the wire
			foundTerminator := false
			for i := len(tt.data); i < len(wire)-1; i++ {
				if wire[i] == ZDLE && wire[i+1] == ZCRCQ {
					t.Logf("Found terminator ZDLE+ZCRCQ at position %d", i)
					foundTerminator = true
					// CRC should follow
					if i+2 >= len(wire) {
						t.Errorf("No CRC bytes after terminator")
					}
					break
				}
			}
			if !foundTerminator {
				t.Errorf("Could not find ZDLE+ZCRCQ terminator in wire bytes")
			}
		})
	}
}
