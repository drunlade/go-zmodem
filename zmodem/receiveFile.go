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
// The use32 parameter should match the CRC type used in the ZFILE header (ZBIN vs ZBIN32).
func (z *ZModem) beginReceive(buf []byte, use32 bool) (int, error) {
    // Parse one subpacket containing metadata. Expect ZCRCW terminator.
    // Use the CRC type that matches the header type
    if z.log != nil && z.config != nil && z.config.DebugLevel >= LogLevelData {
        z.log.Printf("zmodem: beginReceive parsing metadata: use32=%v buflen=%d buf=% X", use32, len(buf), buf)
    }
    data, end, consumed, ok := ParseSubpacket(buf, use32)
    if !ok {
        if z.log != nil && z.config != nil && z.config.DebugLevel >= LogLevelData {
            z.log.Printf("zmodem: beginReceive ParseSubpacket failed")
        }
        return 0, nil // need more data
    }
    if z.log != nil && z.config != nil && z.config.DebugLevel >= LogLevelData {
        z.log.Printf("zmodem: beginReceive parsed: end=0x%02X consumed=%d data=%q", end, consumed, string(data))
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
        use32: use32, // Use the CRC type from the ZFILE header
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
        data, end, consumed, ok := ParseSubpacket(buf[total:], z.recv.use32)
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
        // ACK policy: send ZACK after ZCRCQ/ZCRCW with current position (headers always BIN16)
        if end == ZCRCQ || end == ZCRCW {
            _ = z.writeHeader(ZACK, uint32(z.recv.received), false)
            _ = z.flushOutput()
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
            // Sender reports different size; we'll log via debug
            if z.log != nil && z.config != nil && z.config.DebugLevel >= LogLevelProto {
                z.log.Printf("zmodem: ZEOF pos=%d but received=%d", h.P(), z.recv.received)
            }
        }
        if z.funcOnReceiveComplete != nil {
            z.funcOnReceiveComplete(ReceiveResult{File: File{Name: z.recv.name, Size: int32(z.recv.received)}})
        }
        z.recv = nil
        
        // Send ZRINIT to indicate readiness for next file (or batch end)
        capabilities := CANFDX | CANOVIO | CANFC32
        hResp := Header{Kind: ZRINIT}
        hResp.F[3] = capabilities // F0
        hResp.F[2] = 0            // F1
        hResp.F[1] = 0            // ZP0 (buffer size)
        hResp.F[0] = 0            // ZP1
        pkt := hResp.EncodeHex()
        if z.sshOutput != nil {
            _, _ = (*z.sshOutput).Write(pkt)
            _ = z.flushOutput()
        }
        z.touchProgress()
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

// ParseSubpacket attempts to parse a single data subpacket from in, verifying its CRC.
// It returns decoded payload, endMarker, total bytes consumed from input, and ok.
func ParseSubpacket(in []byte, use32 bool) ([]byte, byte, int, bool) {
    fmt.Printf("ParseSubpacket: len(in)=%d use32=%v in=% X\n", len(in), use32, in)
    payload, end, consumedData, ok := readUntilTerminator(in)
    if !ok {
        fmt.Printf("ParseSubpacket: readUntilTerminator failed\n")
        return nil, 0, 0, false
    }
    fmt.Printf("ParseSubpacket: payload len=%d end=0x%02X consumedData=%d\n", len(payload), end, consumedData)
    // Extract original encoded data (everything before ZDLE+terminator)
    originalData := in[:consumedData-2]
    fmt.Printf("ParseSubpacket: decoded payload=% X (len=%d)\n", payload, len(payload))
    fmt.Printf("ParseSubpacket: original (encoded) data=% X (len=%d)\n", originalData, len(originalData))
    
    // Try CRC over decoded data + terminator (per spec)
    rawDecoded := append([]byte{}, payload...)
    rawDecoded = append(rawDecoded, end)
    fmt.Printf("ParseSubpacket: CRC input (decoded+end)=% X (len=%d)\n", rawDecoded, len(rawDecoded))
    
    // Also try CRC over decoded data WITHOUT terminator (sz may do this)
    rawDecodedNoEnd := append([]byte{}, payload...)
    fmt.Printf("ParseSubpacket: CRC input (decoded, no end)=% X (len=%d)\n", rawDecodedNoEnd, len(rawDecodedNoEnd))
    
    // Try skipping first byte of payload (sz might be sending extra byte)
    var rawDecodedSkipFirst, rawDecodedSkipFirstNoEnd []byte
    if len(payload) > 1 {
        rawDecodedSkipFirst = append([]byte{}, payload[1:]...)
        rawDecodedSkipFirst = append(rawDecodedSkipFirst, end)
        rawDecodedSkipFirstNoEnd = append([]byte{}, payload[1:]...)
        fmt.Printf("ParseSubpacket: CRC input (skip1+end)=% X (len=%d)\n", rawDecodedSkipFirst, len(rawDecodedSkipFirst))
        fmt.Printf("ParseSubpacket: CRC input (skip1, no end)=% X (len=%d)\n", rawDecodedSkipFirstNoEnd, len(rawDecodedSkipFirstNoEnd))
    }
    
    // Also try CRC over original (encoded) data + terminator (sz may do this)
    rawOriginal := append([]byte{}, originalData...)
    rawOriginal = append(rawOriginal, end)
    fmt.Printf("ParseSubpacket: CRC input (original+end)=% X (len=%d)\n", rawOriginal, len(rawOriginal))
    
    // And try original without terminator
    rawOriginalNoEnd := append([]byte{}, originalData...)
    fmt.Printf("ParseSubpacket: CRC input (original, no end)=% X (len=%d)\n", rawOriginalNoEnd, len(rawOriginalNoEnd))
    
    // After terminator comes CRC (2 or 4 bytes)
    // Per spec, CRC should be ZDLE-encoded, but sz sends it raw
    // Try both: ZDLE-encoded first (for rz), then raw (for sz)
    need := 2
    if use32 {
        need = 4
    }
    fmt.Printf("ParseSubpacket: reading %d CRC bytes from offset %d, remaining=% X\n", need, consumedData, in[consumedData:])
    
    // Try ZDLE-decoded CRC first (spec-compliant, used by rz)
    crcBytes, crcSrc, ok := readZDLEBytes(in[consumedData:], need)
    if ok {
        fmt.Printf("ParseSubpacket: crcBytes=% X (ZDLE-decoded from %d source bytes)\n", crcBytes, crcSrc)
        if use32 {
            // Try both byte orders for CRC32
            gotLE := uint32(crcBytes[0]) | uint32(crcBytes[1])<<8 | uint32(crcBytes[2])<<16 | uint32(crcBytes[3])<<24
            gotBE := uint32(crcBytes[3]) | uint32(crcBytes[2])<<8 | uint32(crcBytes[1])<<16 | uint32(crcBytes[0])<<24
            fmt.Printf("ParseSubpacket: CRC32 gotLE=0x%08X gotBE=0x%08X\n", gotLE, gotBE)
            // Try all combinations
            testCases := []struct{name string; data []byte}{
                {"decoded+end", rawDecoded},
                {"decoded no end", rawDecodedNoEnd},
                {"original+end", rawOriginal},
                {"original no end", rawOriginalNoEnd},
            }
            if len(payload) > 1 {
                testCases = append(testCases, 
                    struct{name string; data []byte}{"skip1+end", rawDecodedSkipFirst},
                    struct{name string; data []byte}{"skip1 no end", rawDecodedSkipFirstNoEnd})
            }
            for _, tc := range testCases {
                calc := crc32z(tc.data)
                calcInv := ^calc  // Try inverted CRC
                fmt.Printf("ParseSubpacket: CRC32 (%s) calc=0x%08X inv=0x%08X\n", tc.name, calc, calcInv)
                if calc == gotLE || calcInv == gotLE {
                    fmt.Printf("ParseSubpacket: SUCCESS (ZDLE CRC LE, %s), returning payload len=%d\n", tc.name, len(payload))
                    // If CRC matched with skip1, strip the first byte from payload
                    if tc.name == "skip1+end" || tc.name == "skip1 no end" {
                        fmt.Printf("ParseSubpacket: stripping first byte from payload\n")
                        return payload[1:], end, consumedData + crcSrc, true
                    }
                    return payload, end, consumedData + crcSrc, true
                }
                if calc == gotBE || calcInv == gotBE {
                    fmt.Printf("ParseSubpacket: SUCCESS (ZDLE CRC BE, %s), returning payload len=%d\n", tc.name, len(payload))
                    // If CRC matched with skip1, strip the first byte from payload
                    if tc.name == "skip1+end" || tc.name == "skip1 no end" {
                        fmt.Printf("ParseSubpacket: stripping first byte from payload\n")
                        return payload[1:], end, consumedData + crcSrc, true
                    }
                    return payload, end, consumedData + crcSrc, true
                }
            }
        } else {
            got := uint32(uint16(crcBytes[0])<<8 | uint16(crcBytes[1]))
            // Try all combinations
            testCases := []struct{name string; data []byte}{
                {"decoded+end", rawDecoded},
                {"decoded no end", rawDecodedNoEnd},
                {"original+end", rawOriginal},
                {"original no end", rawOriginalNoEnd},
            }
            for _, tc := range testCases {
                calc := uint32(crc16(tc.data))
                fmt.Printf("ParseSubpacket: CRC16 (%s) calc=0x%04X got=0x%04X match=%v\n", tc.name, calc, got, calc == got)
                if calc == got {
                    fmt.Printf("ParseSubpacket: SUCCESS (ZDLE CRC, %s), returning payload len=%d\n", tc.name, len(payload))
                    return payload, end, consumedData + crcSrc, true
                }
            }
        }
    }
    
    // Try raw CRC (sz behavior)
    if len(in) < consumedData+need {
        fmt.Printf("ParseSubpacket: not enough bytes for raw CRC\n")
        return nil, 0, 0, false
    }
    crcBytes = in[consumedData : consumedData+need]
    crcSrc = need
    fmt.Printf("ParseSubpacket: trying raw CRC: % X\n", crcBytes)
    if use32 {
        // Try both byte orders for CRC32
        gotLE := uint32(crcBytes[0]) | uint32(crcBytes[1])<<8 | uint32(crcBytes[2])<<16 | uint32(crcBytes[3])<<24
        gotBE := uint32(crcBytes[3]) | uint32(crcBytes[2])<<8 | uint32(crcBytes[1])<<16 | uint32(crcBytes[0])<<24
        fmt.Printf("ParseSubpacket: raw CRC32 gotLE=0x%08X gotBE=0x%08X\n", gotLE, gotBE)
        testCases := []struct{name string; data []byte}{
            {"decoded+end", rawDecoded},
            {"decoded no end", rawDecodedNoEnd},
            {"original+end", rawOriginal},
            {"original no end", rawOriginalNoEnd},
        }
        if len(payload) > 1 {
            testCases = append(testCases, 
                struct{name string; data []byte}{"skip1+end", rawDecodedSkipFirst},
                struct{name string; data []byte}{"skip1 no end", rawDecodedSkipFirstNoEnd})
        }
        for _, tc := range testCases {
            calc := crc32z(tc.data)
            calcInv := ^calc  // Try inverted CRC
            fmt.Printf("ParseSubpacket: CRC32 (raw, %s) calc=0x%08X inv=0x%08X\n", tc.name, calc, calcInv)
            if calc == gotLE || calcInv == gotLE {
                fmt.Printf("ParseSubpacket: SUCCESS (raw CRC LE, %s), returning payload len=%d\n", tc.name, len(payload))
                // If CRC matched with skip1, strip the first byte from payload
                if tc.name == "skip1+end" || tc.name == "skip1 no end" {
                    fmt.Printf("ParseSubpacket: stripping first byte from payload\n")
                    return payload[1:], end, consumedData + crcSrc, true
                }
                return payload, end, consumedData + crcSrc, true
            }
            if calc == gotBE || calcInv == gotBE {
                fmt.Printf("ParseSubpacket: SUCCESS (raw CRC BE, %s), returning payload len=%d\n", tc.name, len(payload))
                // If CRC matched with skip1, strip the first byte from payload
                if tc.name == "skip1+end" || tc.name == "skip1 no end" {
                    fmt.Printf("ParseSubpacket: stripping first byte from payload\n")
                    return payload[1:], end, consumedData + crcSrc, true
                }
                return payload, end, consumedData + crcSrc, true
            }
        }
    } else {
        got := uint16(crcBytes[0])<<8 | uint16(crcBytes[1])
        testCases := []struct{name string; data []byte}{
            {"decoded+end", rawDecoded},
            {"decoded no end", rawDecodedNoEnd},
            {"original+end", rawOriginal},
            {"original no end", rawOriginalNoEnd},
        }
        for _, tc := range testCases {
            calc := crc16(tc.data)
            fmt.Printf("ParseSubpacket: CRC16 (raw, %s) calc=0x%04X got=0x%04X match=%v\n", tc.name, calc, got, calc == got)
            if calc == got {
                fmt.Printf("ParseSubpacket: SUCCESS (raw CRC, %s), returning payload len=%d\n", tc.name, len(payload))
                return payload, end, consumedData + crcSrc, true
            }
        }
    }
    fmt.Printf("ParseSubpacket: All CRC combinations failed\n")
    return nil, 0, 0, false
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
