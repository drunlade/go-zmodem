package zmodem

// Utilities: CRC16/CRC32 and ZDLE escaping helpers.

import (
    "hash/crc32"
)

// CRC16-CCITT (poly 0x1021) with initial 0, no reflect, no xorout.
// This variant is widely used in ZModem; data are processed MSB-first.
var crc16Table = [256]uint16{}

func init() {
    const poly uint16 = 0x1021
    for i := 0; i < 256; i++ {
        var c uint16 = uint16(i) << 8
        for j := 0; j < 8; j++ {
            if (c & 0x8000) != 0 {
                c = (c << 1) ^ poly
            } else {
                c <<= 1
            }
        }
        crc16Table[i] = c
    }
}

func crc16(data []byte) uint16 {
    var c uint16
    for _, b := range data {
        c = (c << 8) ^ crc16Table[((c>>8)^uint16(b))&0xFF]
    }
    return c
}

func crc32z(data []byte) uint32 {
    // ZModem uses standard IEEE polynomial for CRC-32
    return crc32.ChecksumIEEE(data)
}

// ZDLE escaping: Per ZModem spec, we must escape:
// - ZDLE itself (0x18)
// - All control characters (< 0x20)
// - DEL (0x7F)
// - Flow control chars with high bit: 0x8D (CR), 0x90 (DLE), 0x91 (XON), 0x93 (XOFF), 0xC0 (@)
// These high-bit variants can interfere with XON/XOFF flow control.
func zdleEncode(in []byte) []byte {
	out := make([]byte, 0, len(in)+len(in)/8)
	for _, b := range in {
		if b == ZDLE || b < 0x20 || b == 0x7F ||
			b == 0x8D || b == 0x90 || b == 0x91 || b == 0x93 || b == 0xC0 {
			out = append(out, ZDLE, b^0x40)
		} else {
			out = append(out, b)
		}
	}
	return out
}

// Reverse of zdleEncode; expects valid sequences. If stray ZDLE at end, it's ignored.
func zdleDecode(in []byte) []byte {
    out := make([]byte, 0, len(in))
    i := 0
    for i < len(in) {
        b := in[i]
        if b == ZDLE {
            if i+1 >= len(in) {
                // dangling ZDLE, drop
                break
            }
            out = append(out, in[i+1]^0x40)
            i += 2
            continue
        }
        out = append(out, b)
        i++
    }
    return out
}
