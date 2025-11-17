package zmodem

import (
    "errors"
    "fmt"
    "os"
    "path/filepath"
    "strconv"
    "strings"
)

// Internal receiver state used while handling an incoming file sent by remote `sz`.
type recvState struct {
    file     *os.File
    name     string
    dir      string
    size     int64
    received int64
    use32    bool // CRC-32 for data/header
}

// beginReceive handles a ZFILE header followed by its metadata subpacket.
// It consumes bytes from buf (which should start at the first byte after the ZFILE header)
// and initializes the receiver state, opens the local file, and sends ZRPOS=0.
// Returns consumed bytes from buf and an error if any.
func (z *ZModem) beginReceive(buf []byte) (int, error) {
    // Parse one subpacket containing metadata. Expect ZCRCW terminator.
    data, end, consumed, ok := parseSubpacket(buf, z.peerCanCRC32 && z.config.UseCRC32)
    if !ok {
        return 0, nil // need more data
    }
    if end != ZCRCW && end != ZCRCE { // tolerate ZCRCE from some senders
        return consumed, fmt.Errorf("unexpected meta end 0x%02X", end)
    }
    name, size, mtime, mode, err := parseZFILEMeta(data)
    if err != nil {
        return consumed, err
    }
    // Currently we don't apply mtime/mode; keep to avoid unused warnings
    _ = mtime
    _ = mode
    // Choose destination directory via callback
    dir := "."
    if z.funcOnReceiveRequest != nil {
        localDir, err := z.funcOnReceiveRequest([]File{{Name: name, Size: int32(size)}})
        if err == nil && localDir != "" {
            dir = localDir
        }
    }
    // Open file for writing (overwrite policy: overwrite existing)
    if err := os.MkdirAll(dir, 0o755); err != nil {
        return consumed, err
    }
    full := filepath.Join(dir, name)
    f, err := os.Create(full)
    if err != nil {
        return consumed, err
    }
    z.recv = &recvState{
        file:  f,
        name:  name,
        dir:   dir,
        size:  size,
        use32: z.peerCanCRC32 && z.config.UseCRC32,
    }
    // Tell sender we’re ready from offset 0 (headers always BIN16)
    _ = z.writeHeader(ZRPOS, 0, false)
    return consumed, nil
}

// handleZDATA consumes one or more subpackets from buf, writing to the open file.
// Returns bytes consumed and whether at least one complete subpacket was processed.
func (z *ZModem) handleZDATA(buf []byte) (int, bool, error) {
    if z.recv == nil || z.recv.file == nil {
        return 0, false, errors.New("no recv state for ZDATA")
    }
    total := 0
    progressed := false
    for {
        data, end, consumed, ok := parseSubpacket(buf[total:], z.recv.use32)
        if !ok {
            break
        }
        if len(data) > 0 {
            n, err := z.recv.file.Write(data)
            if err != nil {
                return total + consumed, progressed, err
            }
            z.recv.received += int64(n)
        }
        // ACK policy: send ZACK after ZCRCQ/ZCRCW (headers always BIN16)
        if end == ZCRCQ || end == ZCRCW {
            _ = z.writeHeader(ZACK, 0, false)
        }
        total += consumed
        progressed = true
        // If end marker indicates end of frame, break; sender should follow with ZEOF or ZDATA header
        if end == ZCRCE || end == ZCRCW {
            break
        }
    }
    return total, progressed, nil
}

// finishReceive handles ZEOF. It validates final position and closes file.
func (z *ZModem) finishReceive(h Header) {
    if z.recv != nil {
        if z.recv.file != nil {
            _ = z.recv.file.Close()
        }
        // Optionally verify position
        if int64(h.P()) != z.recv.received {
            // Sender reports different size; we’ll log via debug
            if z.log != nil && z.config != nil && z.config.DebugLevel >= LogLevelProto {
                z.log.Printf("zmodem: ZEOF pos=%d but received=%d", h.P(), z.recv.received)
            }
        }
        if z.funcOnReceiveComplete != nil {
            z.funcOnReceiveComplete(ReceiveResult{File: File{Name: z.recv.name, Size: int32(z.recv.received)}})
        }
        z.recv = nil
    }
}

// parseZFILEMeta parses lrzsz-style metadata string.
func parseZFILEMeta(b []byte) (name string, size int64, mtime int64, mode int64, err error) {
    // Format: name\x00size SP mtime SP mode SP 0 SP 0\x00
    parts := strings.SplitN(string(b), "\x00", 3)
    if len(parts) < 2 {
        return "", 0, 0, 0, fmt.Errorf("bad ZFILE meta")
    }
    name = parts[0]
    fields := strings.Fields(parts[1])
    if len(fields) < 3 {
        return "", 0, 0, 0, fmt.Errorf("bad ZFILE meta fields")
    }
    sz, _ := strconv.ParseInt(fields[0], 10, 64)
    mt, _ := strconv.ParseInt(fields[1], 10, 64)
    md, _ := strconv.ParseInt(fields[2], 8, 64)
    return name, sz, mt, md, nil
}

// --- Subpacket parsing helpers ---

// parseSubpacket attempts to parse a single data subpacket from in, verifying its CRC.
// It returns decoded payload, endMarker, total bytes consumed from input, and ok.
func parseSubpacket(in []byte, use32 bool) ([]byte, byte, int, bool) {
    payload, end, consumedData, ok := readUntilTerminator(in)
    if !ok {
        return nil, 0, 0, false
    }
    // After terminator comes CRC (2 or 4 bytes), ZDLE-encoded per byte
    need := 2
    if use32 {
        need = 4
    }
    crcBytes, crcSrc, ok := readZDLEBytes(in[consumedData:], need)
    if !ok {
        return nil, 0, 0, false
    }
    // Verify CRC on original decoded payload + end marker
    raw := append([]byte{}, payload...)
    raw = append(raw, end)
    if use32 {
        got := uint32(crcBytes[0])<<24 | uint32(crcBytes[1])<<16 | uint32(crcBytes[2])<<8 | uint32(crcBytes[3])
        if crc32z(raw) != got {
            return nil, 0, consumedData + crcSrc, false
        }
    } else {
        got := uint16(crcBytes[0])<<8 | uint16(crcBytes[1])
        if crc16(raw) != got {
            return nil, 0, consumedData + crcSrc, false
        }
    }
    return payload, end, consumedData + crcSrc, true
}

// readUntilTerminator decodes ZDLE-escaped data until it finds the subpacket terminator.
// It returns the decoded payload (without terminator), the endMarker byte, consumed source bytes, and ok.
func readUntilTerminator(in []byte) ([]byte, byte, int, bool) {
    out := make([]byte, 0, len(in))
    i := 0
    for i < len(in) {
        b := in[i]
        if b == ZDLE {
            if i+1 >= len(in) {
                return nil, 0, 0, false
            }
            nx := in[i+1]
            // Terminators are sent as ZDLE followed by literal end marker (not XORed)
            if nx == ZCRCE || nx == ZCRCG || nx == ZCRCQ || nx == ZCRCW {
                return out, nx, i + 2, true
            }
            // Otherwise this is an escaped data byte: nx ^ 0x40
            out = append(out, nx^0x40)
            i += 2
            continue
        }
        out = append(out, b)
        i++
    }
    return nil, 0, 0, false
}

// readZDLEBytes reads n decoded bytes from the ZDLE-escaped stream.
// Returns the decoded bytes, how many source bytes were consumed, and ok.
func readZDLEBytes(in []byte, n int) ([]byte, int, bool) {
    out := make([]byte, 0, n)
    i := 0
    for i < len(in) && len(out) < n {
        b := in[i]
        if b == ZDLE {
            if i+1 >= len(in) {
                return nil, 0, false
            }
            out = append(out, in[i+1]^0x40)
            i += 2
        } else {
            out = append(out, b)
            i++
        }
    }
    if len(out) < n {
        return nil, 0, false
    }
    return out, i, true
}
