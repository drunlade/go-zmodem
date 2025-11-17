package zmodem

// Protocol constants and enums.

type LogLevel int

const (
    LogLevelNone  LogLevel = 0 // No logging
    LogLevelFuncs LogLevel = 1 // Include function calls like "SendRequest" and "ReceiveRequest" etc.
    LogLevelProto LogLevel = 2 // Include protocol traffic, so "ZRINIT" etc
    LogLevelData  LogLevel = 3 // Include protocol traffic and actual data, though file data should be truncated to the first 64 bytes
)

// Human-friendly names for frame kinds (for logging)
func kindName(k byte) string {
    switch k {
    case ZRQINIT:
        return "ZRQINIT"
    case ZRINIT:
        return "ZRINIT"
    case ZSINIT:
        return "ZSINIT"
    case ZACK:
        return "ZACK"
    case ZFILE:
        return "ZFILE"
    case ZSKIP:
        return "ZSKIP"
    case ZNAK:
        return "ZNAK"
    case ZABORT:
        return "ZABORT"
    case ZFIN:
        return "ZFIN"
    case ZRPOS:
        return "ZRPOS"
    case ZDATA:
        return "ZDATA"
    case ZEOF:
        return "ZEOF"
    case ZFERR:
        return "ZFERR"
    case ZCRC:
        return "ZCRC"
    case ZCHALLENGE:
        return "ZCHALLENGE"
    case ZCOMPL:
        return "ZCOMPL"
    case ZFREECNT:
        return "ZFREECNT"
    case ZCOMMAND:
        return "ZCOMMAND"
    case ZSTDERR:
        return "ZSTDERR"
    default:
        return "0x" // we’ll append hex elsewhere
    }
}

// Link control characters
const (
    ZPAD  byte = 0x2A // '*'
    ZDLE  byte = 0x18 // CAN
    ZBIN  byte = 0x41 // 'A'
    ZHEX  byte = 0x42 // 'B'
    ZBIN32 byte = 0x43 // 'C'
)

// Frame types (subset sufficient for core transfers)
const (
    ZRQINIT   byte = 0x00
    ZRINIT    byte = 0x01
    ZSINIT    byte = 0x02
    ZACK      byte = 0x03
    ZFILE     byte = 0x04
    ZSKIP     byte = 0x05
    ZNAK      byte = 0x06
    ZABORT    byte = 0x07
    ZFIN      byte = 0x08
    ZRPOS     byte = 0x09
    ZDATA     byte = 0x0A
    ZEOF      byte = 0x0B
    ZFERR     byte = 0x0C
    ZCRC      byte = 0x0D
    ZCHALLENGE byte = 0x0E
    ZCOMPL    byte = 0x0F
    ZFREECNT  byte = 0x11
    ZCOMMAND  byte = 0x12
    ZSTDERR   byte = 0x13
)

// Data subpacket ending markers
const (
    ZCRCE byte = 0x68 // CRC next, frame ends, header follows
    ZCRCG byte = 0x69 // CRC next, frame continues nonstop
    ZCRCQ byte = 0x6A // CRC next, send ZACK expected
    ZCRCW byte = 0x6B // CRC next, ZACK expected, end of frame
    ZRUB0 byte = 0x6C
    ZRUB1 byte = 0x6D
)

// Receiver capability flags for ZRINIT (F0/F1)
const (
    CANFDX  byte = 0x01 // Full duplex
    CANOVIO byte = 0x02 // Can overlap I/O
    CANBRK  byte = 0x04
    CANCRY  byte = 0x08
    CANLZW  byte = 0x10
    CANFC32 byte = 0x20 // Can use 32-bit CRC
    ESCCTL  byte = 0x40 // Escape all control characters
    ESC8    byte = 0x80 // Escape 8th-bit characters
)
