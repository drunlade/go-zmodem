package zmodem

import "testing"

func TestHeader_Binary16_EncodeDecode(t *testing.T) {
	h := Header{Kind: ZFILE}
	h.SetP(0x11223344)
	b := h.EncodeBinary()
	rh, n, ok := DecodeBinary(b)
	if !ok {
		t.Fatalf("failed to decode binary16 header")
	}
	if n != len(b) {
		t.Fatalf("consumed %d != len(%d)", n, len(b))
	}
	if rh.Kind != h.Kind || rh.P() != h.P() || rh.UseCRC32 {
		t.Fatalf("decoded header mismatch: %+v vs %+v", rh, h)
	}
}

func TestHeader_Binary32_EncodeDecode(t *testing.T) {
	h := Header{Kind: ZDATA, UseCRC32: true}
	h.SetP(0x01020304)
	b := h.EncodeBinary()
	rh, n, ok := DecodeBinary(b)
	if !ok {
		t.Fatalf("failed to decode binary32 header")
	}
	if n != len(b) {
		t.Fatalf("consumed %d != len(%d)", n, len(b))
	}
	if rh.Kind != h.Kind || rh.P() != h.P() || !rh.UseCRC32 {
		t.Fatalf("decoded header mismatch: %+v vs %+v", rh, h)
	}
}

func TestHeader_Hex_EncodeDecode(t *testing.T) {
	h := Header{Kind: ZRINIT}
	h.F = [4]byte{CANFC32 | CANFDX, ESCCTL, 0x00, 0x00}
	b := h.EncodeHex()
	rh, n, ok := DecodeHex(b)
	if !ok {
		t.Fatalf("failed to decode hex header")
	}
	if n != len(b) {
		t.Fatalf("consumed %d != len(%d)", n, len(b))
	}
	if rh.Kind != h.Kind || rh.F != h.F {
		t.Fatalf("decoded header mismatch: %+v vs %+v", rh, h)
	}
}

func TestScanForHeader_FindsAtOffset(t *testing.T) {
	h := Header{Kind: ZFIN}
	bs := h.EncodeBinary()
	prefix := []byte("hello world ")
	buf := append(prefix, bs...)
	rh, start, consumed, ok := ScanForHeader(buf)
	if !ok {
		t.Fatalf("failed to scan header in buffer")
	}
	if start != len(prefix) {
		t.Fatalf("start index mismatch: got=%d want=%d", start, len(prefix))
	}
	if consumed != len(bs) {
		t.Fatalf("consumed mismatch: got=%d want=%d", consumed, len(bs))
	}
	if rh.Kind != ZFIN {
		t.Fatalf("wrong kind: got=%d", rh.Kind)
	}
}
