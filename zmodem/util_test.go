package zmodem

import (
    "testing"
)

func TestCRC16_CCITT_XModem_123456789(t *testing.T) {
    // For CRC-CCITT with init 0 (XModem variant), "123456789" -> 0x31C3
    v := []byte("123456789")
    got := crc16(v)
    const want uint16 = 0x31C3
    if got != want {
        t.Fatalf("crc16 got=0x%04X want=0x%04X", got, want)
    }
}

func TestCRC32_IEEE_123456789(t *testing.T) {
    v := []byte("123456789")
    got := crc32z(v)
    const want uint32 = 0xCBF43926
    if got != want {
        t.Fatalf("crc32 got=0x%08X want=0x%08X", got, want)
    }
}

func TestZDLE_RoundTrip(t *testing.T) {
    // include control bytes and ZDLE itself
    src := []byte{0x00, 0x01, ZDLE, 0x11, 0x13, 0x7F, 0x41, 0x80}
    enc := zdleEncode(src)
    dec := zdleDecode(enc)
    if string(dec) != string(src) {
        t.Fatalf("zdle round-trip mismatch: got=%v want=%v", dec, src)
    }
}
