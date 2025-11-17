package zmodem

import (
	"bytes"
	"io"
	"testing"
)

// Test that our subpacket encoding produces valid ZModem data subpackets
// according to the spec: ZDLE-encoded data + ZDLE + frameend + ZDLE-encoded CRC
func TestSubpacketEncodingFormat(t *testing.T) {
	// Create a test ZModem instance
	var buf bytes.Buffer
	var output io.Writer = &buf
	z := &ZModem{
		sshOutput: &output,
		config:    DefaultConfig,
	}

	// Test data: simple ASCII string with no control characters
	testData := []byte("Hello ZModem")

	// Encode with ZCRCW and CRC-16
	err := z.writeSubpacket(testData, ZCRCW, false)
	if err != nil {
		t.Fatalf("writeSubpacket failed: %v", err)
	}

	wire := buf.Bytes()
	t.Logf("Wire bytes (%d): % X", len(wire), wire)

	// According to spec, format should be:
	// 1. ZDLE-encoded data (no control chars, so should be unchanged)
	// 2. ZDLE (0x18)
	// 3. ZCRCW (0x6B)
	// 4. CRC-16 high byte (ZDLE-encoded if needed)
	// 5. CRC-16 low byte (ZDLE-encoded if needed)

	// Calculate expected CRC
	crcData := append([]byte{}, testData...)
	crcData = append(crcData, ZCRCW)
	expectedCRC := crc16(crcData)
	crcHigh := byte(expectedCRC >> 8)
	crcLow := byte(expectedCRC & 0xFF)

	t.Logf("Expected CRC: 0x%04X (bytes: %02X %02X)", expectedCRC, crcHigh, crcLow)

	// Expected wire format (assuming no escaping needed for test data and CRC)
	expected := append([]byte{}, testData...)
	expected = append(expected, ZDLE, ZCRCW)
	// Encode CRC bytes (might be escaped)
	expected = append(expected, zdleEncode([]byte{crcHigh, crcLow})...)

	if !bytes.Equal(wire, expected) {
		t.Errorf("Wire format mismatch\nGot:      % X\nExpected: % X", wire, expected)
	}
}

// Test that our CRC-16 implementation matches the ZModem spec (CRC-16/XMODEM)
func TestCRC16Implementation(t *testing.T) {
	// Test vectors from ZModem spec
	tests := []struct {
		name     string
		data     []byte
		expected uint16
	}{
		{
			name:     "empty",
			data:     []byte{},
			expected: 0x0000,
		},
		{
			name:     "single byte 0x00",
			data:     []byte{0x00},
			expected: 0x0000,
		},
		{
			name:     "ASCII '1'",
			data:     []byte{'1'},
			expected: 0x2672,
		},
		{
			name:     "123456789",
			data:     []byte("123456789"),
			expected: 0x31C3, // Standard CRC-16/XMODEM check value
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := crc16(tt.data)
			if result != tt.expected {
				t.Errorf("CRC mismatch for %s: got 0x%04X, expected 0x%04X", tt.name, result, tt.expected)
			}
		})
	}
}

// Test header encoding to ensure position bytes are in correct order (little-endian)
func TestHeaderPositionEncoding(t *testing.T) {
	tests := []struct {
		name     string
		position uint32
		expected [4]byte // F3/P0, F2/P1, F1/P2, F0/P3 (little-endian)
	}{
		{
			name:     "zero",
			position: 0,
			expected: [4]byte{0x00, 0x00, 0x00, 0x00},
		},
		{
			name:     "1024",
			position: 1024,
			expected: [4]byte{0x00, 0x04, 0x00, 0x00}, // 1024 = 0x0400
		},
		{
			name:     "2048",
			position: 2048,
			expected: [4]byte{0x00, 0x08, 0x00, 0x00}, // 2048 = 0x0800
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			h := Header{}
			h.SetP(tt.position)

			if h.F != tt.expected {
				t.Errorf("Position encoding mismatch for %d:\nGot:      [%02X %02X %02X %02X]\nExpected: [%02X %02X %02X %02X]",
					tt.position,
					h.F[0], h.F[1], h.F[2], h.F[3],
					tt.expected[0], tt.expected[1], tt.expected[2], tt.expected[3])
			}

			// Verify round-trip
			decoded := h.P()
			if decoded != tt.position {
				t.Errorf("Position round-trip failed: encoded %d, decoded %d", tt.position, decoded)
			}
		})
	}
}

// Test that ZDLE escaping works correctly
func TestZDLEEscaping(t *testing.T) {
	tests := []struct {
		name     string
		input    []byte
		expected []byte
	}{
		{
			name:     "no escaping needed",
			input:    []byte("Hello"),
			expected: []byte("Hello"),
		},
		{
			name:     "ZDLE itself",
			input:    []byte{ZDLE},
			expected: []byte{ZDLE, ZDLE ^ 0x40},
		},
		{
			name:     "control character 0x0A (LF)",
			input:    []byte{0x0A},
			expected: []byte{ZDLE, 0x0A ^ 0x40},
		},
		{
			name:     "DEL (0x7F)",
			input:    []byte{0x7F},
			expected: []byte{ZDLE, 0x7F ^ 0x40},
		},
		{
			name:     "mixed data",
			input:    []byte{0x41, 0x0A, 0x42, ZDLE, 0x43},
			expected: []byte{0x41, ZDLE, 0x0A ^ 0x40, 0x42, ZDLE, ZDLE ^ 0x40, 0x43},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			encoded := zdleEncode(tt.input)
			if !bytes.Equal(encoded, tt.expected) {
				t.Errorf("ZDLE encoding mismatch\nInput:    % X\nGot:      % X\nExpected: % X", tt.input, encoded, tt.expected)
			}

			// Test round-trip
			decoded := zdleDecode(encoded)
			if !bytes.Equal(decoded, tt.input) {
				t.Errorf("ZDLE round-trip failed\nOriginal: % X\nDecoded:  % X", tt.input, decoded)
			}
		})
	}
}
