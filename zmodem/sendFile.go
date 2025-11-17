package zmodem

import (
	"fmt"
	"io"
	"path/filepath"
	"strconv"
	"time"
)

// headerEvent represents a header received from the peer that the sender cares about.
type headerEvent struct {
	kind byte
	pos  uint32 // used for ZRPOS
}

// sendState holds coordination between downstream header processing and the sender loop.
type sendState struct {
	file         File
	use32        bool
	offset       uint32
	ackCh        chan headerEvent
	lastAck      uint32
	retriedZFILE bool
	zrposCount   int    // Track consecutive ZRPOS for same position
	lastZRPOSPos uint32 // Last position that got ZRPOS
}

// sendFiles implements a minimal ZModem SEND flow (remote runs `rz`).
// It currently supports sending a single file end-to-end using binary headers
// with CRC-16 by default, upgrading to CRC-32 if the peer advertised CANFC32.
func (z *ZModem) sendFiles(files []File) error {
	if len(files) == 0 || z.sshOutput == nil {
		return nil
	}
	// Only handle first file for now (batch later)
	f := files[0]
	// Negotiate CRC width: default 16; upgrade to 32 if config allows and peer offered.
	use32 := false
	if z.config != nil && z.config.UseCRC32 && z.peerCanCRC32 {
		use32 = true
	}

	// Initialize sender state and coordination channel
	st := &sendState{file: f, use32: use32, offset: 0, ackCh: make(chan headerEvent, 8)}
	z.mu.Lock()
	z.sender = st
	z.mu.Unlock()
	// Note: we don't clear z.sender here in defer because the caller needs it for closeSessionAfterSend

	// 1) Send ZFILE + metadata (ZCRCW), then wait for ZACK or ZRPOS
	if err := z.writeZFILE(f, use32); err != nil {
		return err
	}
	z.touchProgress()
	// Wait for either ZACK or ZRPOS indicating where to start
	startAt, err := z.waitForAckOrRPOS(st)
	if err != nil {
		return err
	}
	st.offset = startAt
	st.lastAck = startAt

	// 2) Send ZDATA starting at offset, stream file
	if err := z.streamFileDataWithAcks(st); err != nil {
		// On streaming error, attempt cancel/close to release the peer cleanly
		_ = z.cancelAndClose()
		return err
	}

	// 3) Send ZEOF with final offset (only after fully ACKed)
	if err := z.writeZEOF(uint32(f.Size), use32); err != nil {
		return err
	}
	// Flush after ZEOF so receiver sees it immediately
	if err := z.flushOutput(); err != nil {
		return err
	}
	z.touchProgress()

	// 4) Close handshake is handled by the caller (closeSessionAfterSend)
	// We return here so downstreamLoop can continue processing incoming headers (ZRINIT, ZFIN)
	// Don't clear z.sender yet - the caller needs it for the close handshake

	if z.funcOnSendComplete != nil {
		z.funcOnSendComplete(SendResult{File: f, Err: nil})
	}
	return nil
}

func (z *ZModem) writeHeader(kind byte, p uint32, use32 bool) error {
	h := Header{Kind: kind, UseCRC32: use32}
	h.SetP(p)
	pkt := h.EncodeBinary()
	if z.log != nil && z.config != nil && z.config.DebugLevel >= LogLevelProto {
		mode := "BIN16"
		if use32 {
			mode = "BIN32"
		}
		name := kindName(kind)
		if name == "0x" {
			z.log.Printf("zmodem TX header: kind=0x%02X p=%d mode=%s", kind, p, mode)
		} else {
			z.log.Printf("zmodem TX header: %s p=%d mode=%s", name, p, mode)
		}
	}
	_, err := (*z.sshOutput).Write(pkt)
	if err == nil {
		z.touchProgress()
	}
	return err
}

// ZFILE metadata subpacket format (classic lrzsz):
// "name\x00size SP mtime SP mode SP 0 SP 0\x00"
// Headers are always sent as BIN16; data subpacket may use CRC32 when negotiated.
func (z *ZModem) writeZFILE(f File, dataUse32 bool) error {
	// Always use BIN16 for the header regardless of CANFC32
	if err := z.writeHeader(ZFILE, 0, false); err != nil {
		return err
	}
	// Build metadata string
	name := f.Name
	if name == "" {
		name = filepath.Base(f.Path)
	}
	sz := strconv.FormatInt(int64(f.Size), 10)
	mtime := strconv.FormatInt(f.ModTime.Unix(), 10)
	mode := strconv.FormatInt(int64(f.Mode&0xFFFF), 8)
	meta := []byte(fmt.Sprintf("%s\x00%s %s %s 0 0\x00", name, sz, mtime, mode))
	// Send data subpacket with ZCRCW (expects ZACK)
	if z.log != nil && z.config != nil && z.config.DebugLevel >= LogLevelProto {
		crcMode := "CRC16"
		if dataUse32 {
			// We intentionally use CRC16 for ZFILE meta for maximum interop
			crcMode = "CRC16(meta)"
		}
		z.log.Printf("zmodem TX meta: name=%q size=%d mtime=%s mode=%o (meta %s)", name, f.Size, f.ModTime.UTC().Format(time.RFC3339), f.Mode, crcMode)
		if z.config.DebugLevel >= LogLevelData {
			z.log.Printf("zmodem TX meta raw: % X (len=%d)", meta, len(meta))
		}
	}
	// For broad compatibility, send ZFILE meta with CRC16 even if data will use CRC32
	if err := z.writeSubpacket(meta, ZCRCW, false); err != nil {
		return err
	}
	// Flush after ZFILE so receiver sees it immediately
	return z.flushOutput()
}

// streamFileDataWithAcks streams the file while honoring ZACK/ZRPOS from the peer.
func (z *ZModem) streamFileDataWithAcks(st *sendState) error {
	f := st.file
	if f.Handle == nil {
		return fmt.Errorf("file handle is nil")
	}
	// Seek to requested offset if any
	if st.offset > 0 {
		if _, err := f.Handle.Seek(int64(st.offset), io.SeekStart); err != nil {
			return err
		}
	}
	// Send ZDATA header with current position (always BIN16 headers)
	if err := z.writeHeader(ZDATA, st.offset, false); err != nil {
		return err
	}
	// Flush after ZDATA header so receiver sees it immediately
	if err := z.flushOutput(); err != nil {
		return err
	}
	z.touchProgress()
	// Stream chunks with windowing: send ZCRCQ periodically to solicit ZACK
	bufSize := 1024
	if z.config != nil && z.config.PacketSize > 0 {
		bufSize = z.config.PacketSize
	}
	buf := make([]byte, bufSize)
	sent := int64(st.offset)
	// Window size (bytes between required ACKs). Default to 4 packets if not set.
	windowSize := z.config.WindowSize
	if windowSize <= 0 {
		windowSize = bufSize * 4
	}
	windowSent := 0
	var lastProg time.Time
	var isLastPacket bool // Track if current packet is the last one
	for {
		// Non-blocking check for events during streaming
		select {
		case ev := <-st.ackCh:
			if ev.kind == ZRPOS {
				// Seek and restart from requested position
				if z.log != nil && z.config != nil && z.config.DebugLevel >= LogLevelProto {
					z.log.Printf("zmodem SND: ZRPOS in stream, seeking to pos=%d", ev.pos)
				}
				if _, err := f.Handle.Seek(int64(ev.pos), io.SeekStart); err != nil {
					return err
				}
				st.offset = ev.pos
				st.lastAck = ev.pos
				sent = int64(st.offset)
				windowSent = 0
				// Send ZDATA and immediately continue streaming
				if err := z.writeHeader(ZDATA, st.offset, false); err != nil {
					return err
				}
				if err := z.flushOutput(); err != nil {
					return err
				}
				z.touchProgress()
				continue
			} else if ev.kind == ZACK {
				// Async ACK from ZCRCQ - update our tracking
				if z.log != nil && z.config != nil && z.config.DebugLevel >= LogLevelData {
					z.log.Printf("zmodem SND: received async ZACK for pos=%d", ev.pos)
				}
				st.lastAck = ev.pos
				z.touchProgress()
				// Continue sending
			}
		default:
		}

		n, rerr := f.Handle.Read(buf)
		if n > 0 {
			sent += int64(n)
			windowSent += n
			
			// Check if this is the last packet BEFORE incrementing offset
			// Note: io.EOF is returned AFTER reading last bytes, not WITH them
			isLastPacket = rerr == io.EOF || (st.offset+uint32(n) >= uint32(f.Size))
			
			if z.log != nil && z.config != nil && z.config.DebugLevel >= LogLevelData {
				z.log.Printf("zmodem SND: EOF check: offset=%d n=%d sum=%d fileSize=%d isLast=%v rerr=%v",
					st.offset, n, st.offset+uint32(n), f.Size, isLastPacket, rerr)
			}
			
			// Now update st.offset to track current position for next iteration
			st.offset += uint32(n)
			
			// Choose subpacket terminator based on EOF first, then window size
			// ZCRCG: streaming, no ACK needed (most packets)
			// ZCRCQ: request ACK at window boundaries for flow control (mid-transfer)
			// ZCRCW: end of file/frame, wait for final ACK
			// CRITICAL: If at EOF, always use ZCRCW even if at window boundary!
			// Using ZCRCQ at EOF confuses receiver (says "more data coming" then sends ZEOF)

			end := ZCRCG // Default: streaming mode
			if isLastPacket {
				// Last chunk of file - MUST use ZCRCW to signal frame end
				end = ZCRCW
			} else if windowSent >= windowSize {
				// Reached window boundary (but not EOF) - request ACK for flow control
				end = ZCRCQ
			}
			if err := z.writeSubpacket(buf[:n], end, st.use32); err != nil {
				return err
			}
			// Handle different subpacket terminators:
			// ZCRCG: streaming, no ACK needed - just continue
			// ZCRCQ: ACK requested but frame continues - flush and continue sending (ACK arrives async)
			// ZCRCW: frame end, must wait for ACK before continuing
			if end == ZCRCW {
				// ZCRCW: Wait for ACK (frame end)
				if err := z.flushOutput(); err != nil {
					return err
				}
				if z.log != nil && z.config != nil && z.config.DebugLevel >= LogLevelProto {
					z.log.Printf("zmodem SND: waiting for ACK at pos=%d after ZCRCW (frame end)", uint32(sent))
				}
				ackPos, resumed, err := z.waitForZACK(st)
				if err != nil {
					return err
				}
				if resumed {
					// We repositioned on ZRPOS; reflect that in our counters
					sent = int64(st.offset)
					windowSent = 0
					// Small delay to let receiver recover from error condition
					time.Sleep(50 * time.Millisecond)
				} else {
					// On ZACK, update lastAck from peer if provided, else use our sent
					if ackPos != 0 {
						st.lastAck = ackPos
					} else {
						st.lastAck = uint32(sent)
					}
					windowSent = 0
					// After ZCRCW + ZACK at EOF: exit loop to send ZEOF
					// Note: ZCRCW can also be used mid-transfer to end a frame, but we only use it at EOF
					if isLastPacket {
						// Last packet sent with ZCRCW and ACKed - exit to send ZEOF
						break
					} else {
						// ZCRCW used mid-transfer (rare) - start new ZDATA frame
						st.offset = uint32(sent)
						if err := z.writeHeader(ZDATA, st.offset, false); err != nil {
							return err
						}
						if err := z.flushOutput(); err != nil {
							return err
						}
						z.touchProgress()
					}
				}
			} else if end == ZCRCQ {
				// ZCRCQ: Request ACK and WAIT for it (flow control)
				// Frame continues after ACK (no new ZDATA header needed)
				if err := z.flushOutput(); err != nil {
					return err
				}
				if z.log != nil && z.config != nil && z.config.DebugLevel >= LogLevelProto {
					z.log.Printf("zmodem SND: waiting for ACK at pos=%d after ZCRCQ (window=%d bytes)", uint32(sent), windowSent)
				}
				ackPos, resumed, err := z.waitForZACK(st)
				if err != nil {
					return err
				}
				if resumed {
					// We repositioned on ZRPOS; reflect that in our counters
					sent = int64(st.offset)
					windowSent = 0
					// Small delay to let receiver recover from error condition
					time.Sleep(50 * time.Millisecond)
				} else {
					// On ZACK, update lastAck from peer if provided, else use our sent
					if ackPos != 0 {
						st.lastAck = ackPos
					} else {
						st.lastAck = uint32(sent)
					}
					windowSent = 0
					// After ZCRCQ: continue sending subpackets in the same frame (no new ZDATA)
				}
			} else if z.log != nil && z.config != nil && z.config.DebugLevel >= LogLevelData {
				// Log streaming packets (ZCRCG) at data debug level
				z.log.Printf("zmodem SND: streaming at pos=%d with ZCRCG (window=%d/%d bytes)", uint32(sent), windowSent, windowSize)
			}
			// progress callback
			if z.funcOnProgress != nil && time.Since(lastProg) >= time.Duration(z.config.ProgressInterval)*time.Millisecond {
				if f.Size > 0 {
					pct := int((sent * 100) / int64(f.Size))
					if pct > 100 {
						pct = 100
					}
					z.funcOnProgress(pct)
				}
				lastProg = time.Now()
				z.touchProgress()
			}
		}
		if rerr == io.EOF {
			break
		}
		if rerr != nil {
			return rerr
		}
	}
	return nil
}

func (z *ZModem) writeZEOF(pos uint32, use32 bool) error {
	// Always BIN16 for headers
	return z.writeHeader(ZEOF, pos, false)
}

// writeSubpacket writes a ZDLE-escaped data subpacket ending with endMarker and CRC (16 or 32-bit).
// CRC is computed over data bytes followed by the endMarker byte.
func (z *ZModem) writeSubpacket(data []byte, endMarker byte, use32 bool) error {
	if z.sshOutput == nil {
		return nil
	}
	// Compute CRC over data + endMarker (on original bytes)
	raw := append([]byte{}, data...)
	raw = append(raw, endMarker)
	var out []byte
	// ZDLE-encode data bytes first
	out = append(out, zdleEncode(data)...)
	// Per spec, subpacket terminator is sent as ZDLE followed by the endMarker (not XORed)
	out = append(out, ZDLE, endMarker)
	// CRC bytes are ZDLE-encoded per spec
	var crcVal uint32
	if use32 {
		c := crc32z(raw)
		crcVal = c
		// CRC32 is sent in little-endian order (LSB first)
		crc := []byte{byte(c), byte(c >> 8), byte(c >> 16), byte(c >> 24)}
		out = append(out, zdleEncode(crc)...)
	} else {
		c := crc16(raw)
		crcVal = uint32(c)
		crc := []byte{byte(c >> 8), byte(c)}
		if z.log != nil && z.config != nil && z.config.DebugLevel >= LogLevelData {
			z.log.Printf("zmodem TX subpkt: CRC16=[%02X %02X] encoded=[% X]", crc[0], crc[1], zdleEncode(crc))
		}
		out = append(out, zdleEncode(crc)...)
	}
	if z.log != nil && z.config != nil {
		if z.config.DebugLevel >= LogLevelData {
			// log first 64 bytes of data and encoded output
			max := 64
			if len(data) < max {
				max = len(data)
			}
			maxOut := 128
			if len(out) < maxOut {
				maxOut = len(out)
			}
			markerName := "?"
			switch endMarker {
			case ZCRCG:
				markerName = "ZCRCG"
			case ZCRCQ:
				markerName = "ZCRCQ"
			case ZCRCW:
				markerName = "ZCRCW"
			case ZCRCE:
				markerName = "ZCRCE"
			}
			z.log.Printf("zmodem TX subpkt: end=%s(0x%02X) len=%d CRC=0x%04X dataPrefix=% X", markerName, endMarker, len(data), crcVal, data[:max])
			z.log.Printf("zmodem TX subpkt: encoded len=%d prefix=% X", len(out), out[:maxOut])
			// Show last 64 bytes of original data to check for problematic sequences near packet end
			if len(data) > 64 {
				z.log.Printf("zmodem TX subpkt: dataSuffix=% X", data[len(data)-64:])
			}
			// Log the WIRE bytes (what actually gets written)
			z.log.Printf("zmodem TX subpkt: WIRE BYTES (first 80): % X", out[:min(80, len(out))])
			// Show last 32 bytes of wire to see frame ending (ZDLE+endMarker+CRC)
			if len(out) > 32 {
				z.log.Printf("zmodem TX subpkt: WIRE BYTES (last 32): % X", out[len(out)-32:])
			}
			// Show exact total wire length
			z.log.Printf("zmodem TX subpkt: total WIRE length=%d (data=%d + framing/CRC overhead=%d)", len(out), len(data), len(out)-len(data))
		} else if z.config.DebugLevel >= LogLevelProto {
			markerName := "?"
			switch endMarker {
			case ZCRCG:
				markerName = "ZCRCG"
			case ZCRCQ:
				markerName = "ZCRCQ"
			case ZCRCW:
				markerName = "ZCRCW"
			case ZCRCE:
				markerName = "ZCRCE"
			}
			z.log.Printf("zmodem TX subpkt: end=%s(0x%02X) len=%d CRC=0x%04X encoded=%d", markerName, endMarker, len(data), crcVal, len(out))
		}
	}
	_, err := (*z.sshOutput).Write(out)
	if err == nil {
		z.touchProgress()
	}
	return err
}

// simple helper for local logging decisions (kept private to this file if needed elsewhere later)
// func ternary[T any](cond bool, a, b T) T { if cond { return a }; return b }

// waitForAckOrRPOS waits for either ZACK or ZRPOS; returns starting offset.
func (z *ZModem) waitForAckOrRPOS(st *sendState) (uint32, error) {
	timeout := time.Duration(z.config.ReceiveTimeout) * time.Millisecond
	deadline := time.Now().Add(timeout)
	for {
		select {
		case ev := <-st.ackCh:
			if ev.kind == ZACK {
				// Some peers report the acknowledged position in ZACK
				return ev.pos, nil
			}
			if ev.kind == ZRPOS {
				return ev.pos, nil
			}
			if ev.kind == ZSKIP {
				// Receiver is skipping this file
				if z.log != nil && z.config != nil && z.config.DebugLevel >= LogLevelProto {
					z.log.Printf("zmodem SND: received ZSKIP — peer rejected file")
				}
				// Return error; the caller will handle closing the session properly
				return 0, fmt.Errorf("peer skipped file")
			}
			if ev.kind == ZRINIT {
				// Receiver is likely rejecting our ZFILE/meta. Retry once with BIN16 header and current data CRC policy.
				if !st.retriedZFILE {
					if z.log != nil && z.config != nil && z.config.DebugLevel >= LogLevelProto {
						z.log.Printf("zmodem SND: received ZRINIT after ZFILE — retrying ZFILE with BIN16 headers")
					}
					if err := z.writeZFILE(st.file, st.use32); err != nil {
						return 0, err
					}
					z.touchProgress()
					st.retriedZFILE = true
					deadline = time.Now().Add(timeout)
					continue
				}
				return 0, fmt.Errorf("peer keeps sending ZRINIT — ZFILE rejected")
			}
			if ev.kind == ZFIN {
				// Peer closing early; reply with "OO" and end
				if z.sshOutput != nil {
					_, _ = (*z.sshOutput).Write([]byte("OO"))
					_ = z.flushOutput()
				}
				return 0, fmt.Errorf("peer closed")
			}
		default:
			if time.Now().After(deadline) {
				return 0, fmt.Errorf("timeout waiting for ACK/ZRPOS")
			}
			time.Sleep(25 * time.Millisecond)
		}
	}
}

// waitForZACK waits for a ZACK from the peer or times out.
// waitForZACK waits for a ZACK (with optional pos) or ZRPOS. It performs limited retries
// by reasserting ZDATA from the last known acknowledged offset. It returns:
//
//	ackPos: the peer-reported acknowledged position (0 if not provided)
//	resumed: true if a ZRPOS was handled (sender repositioned)
func (z *ZModem) waitForZACK(st *sendState) (ackPos uint32, resumed bool, err error) {
	timeout := time.Duration(z.config.ReceiveTimeout) * time.Millisecond
	deadline := time.Now().Add(timeout)
	retries := 0
	maxRetries := z.config.MaxRetries
	maxZRPOS := 10 // Limit consecutive ZRPOS to prevent infinite loops
	for {
		select {
		case ev := <-st.ackCh:
			if ev.kind == ZACK {
				z.touchProgress()
				return ev.pos, false, nil
			}
			if ev.kind == ZRPOS {
				// Receiver wants us to resend from this position
				// This is often due to CRC error or lost packet
				// Track consecutive ZRPOS for the same position to detect stuck states
				if ev.pos == st.lastZRPOSPos {
					st.zrposCount++
					if st.zrposCount >= maxZRPOS {
						if z.log != nil {
							z.log.Printf("zmodem SND: too many ZRPOS for same position %d, giving up", ev.pos)
						}
						return 0, false, fmt.Errorf("receiver keeps rejecting position %d after %d attempts", ev.pos, st.zrposCount)
					}
				} else {
					st.zrposCount = 1
					st.lastZRPOSPos = ev.pos
				}

				if z.log != nil && z.config != nil && z.config.DebugLevel >= LogLevelProto {
					z.log.Printf("zmodem SND: ZRPOS during wait for ACK (attempt %d), seeking to pos=%d", st.zrposCount, ev.pos)
				}
				// Seek to requested position
				newPos, err := st.file.Handle.Seek(int64(ev.pos), io.SeekStart)
				if err != nil {
					return 0, false, err
				}
				if z.log != nil && z.config != nil && z.config.DebugLevel >= LogLevelProto {
					z.log.Printf("zmodem SND: seeked to file offset %d (requested %d)", newPos, ev.pos)
				}
				// Send ZDATA header at that position
				if err := z.writeHeader(ZDATA, ev.pos, false); err != nil {
					return 0, false, err
				}
				if err := z.flushOutput(); err != nil {
					return 0, false, err
				}
				// Update our position tracking
				st.offset = ev.pos
				st.lastAck = ev.pos
				z.touchProgress()
				// Reset deadline to give more time after reposition
				deadline = time.Now().Add(timeout)
				// Signal caller to reposition and continue
				return ev.pos, true, nil
			}
			if ev.kind == ZFIN {
				if z.sshOutput != nil {
					_, _ = (*z.sshOutput).Write([]byte("OO"))
					_ = z.flushOutput()
				}
				return 0, false, fmt.Errorf("peer closed")
			}
		default:
			if time.Now().After(deadline) {
				// Timeout waiting for ACK: retransmit from last acknowledged position (header + one subpacket ending ZCRCQ)
				pos := st.lastAck
				if pos == 0 {
					pos = st.offset
				}
				if z.log != nil && z.config != nil && z.config.DebugLevel >= LogLevelProto {
					z.log.Printf("zmodem SND: timeout waiting for ZACK — retransmit probe from pos=%d (retry %d)", pos, retries+1)
				}
				if err := z.resendProbe(st, pos); err != nil {
					return 0, false, err
				}
				deadline = time.Now().Add(timeout)
				retries++
				if maxRetries > 0 && retries >= maxRetries {
					return 0, false, fmt.Errorf("max retries waiting for ZACK reached")
				}
			}
			time.Sleep(25 * time.Millisecond)
		}
	}
}

// resendProbe retransmits a small, soliciting window from the given position: ZDATA header + 1 packet ending with ZCRCQ.
// It does not disturb the main sender stream file offset; it seeks back after sending.
func (z *ZModem) resendProbe(st *sendState, pos uint32) error {
	f := st.file.Handle
	// Save current position
	cur, _ := f.Seek(0, io.SeekCurrent)
	// Seek to pos and read one packet
	if _, err := f.Seek(int64(pos), io.SeekStart); err != nil {
		return err
	}
	// Send ZDATA header and one subpacket
	if err := z.writeHeader(ZDATA, pos, false); err != nil {
		return err
	}
	size := z.config.PacketSize
	if size <= 0 {
		size = 1024
	}
	buf := make([]byte, size)
	n, rerr := f.Read(buf)
	if n > 0 {
		end := ZCRCQ
		if rerr == io.EOF {
			end = ZCRCW
		}
		if err := z.writeSubpacket(buf[:n], end, st.use32); err != nil {
			return err
		}
	}
	// Restore file position
	_, _ = f.Seek(cur, io.SeekStart)
	z.touchProgress()
	return nil
}

// finishSendClose coordinates the close handshake.
func (z *ZModem) finishSendClose(st *sendState) error {
	// Wait for peer ZRINIT or ZFIN; also honor ZRPOS to resume even after ZEOF
	if z.log != nil && z.config != nil && z.config.DebugLevel >= LogLevelProto {
		z.log.Printf("zmodem SND: finishSendClose - waiting for ZRINIT or ZFIN from receiver")
	}
	timeout := time.Duration(z.config.ReceiveTimeout) * time.Millisecond
	deadline := time.Now().Add(timeout)
	sawZRINIT := false
	for {
		select {
		case ev := <-st.ackCh:
			if z.log != nil && z.config != nil && z.config.DebugLevel >= LogLevelProto {
				z.log.Printf("zmodem SND: finishSendClose - received event: %v", ev.kind)
			}
			if ev.kind == ZRINIT {
				sawZRINIT = true
				// send ZFIN to close
				if err := z.sendZFIN(); err != nil {
					return err
				}
				z.touchProgress()
			} else if ev.kind == ZFIN {
				// peer requests session close; reply with "OO" and leave active mode
				if z.sshOutput != nil {
					// Send "OO" followed by newline and carriage return to help rz exit
					_, _ = (*z.sshOutput).Write([]byte("OO\r\n"))
					_ = z.flushOutput()
					// Send an extra newline to help trigger rz exit
					time.Sleep(50 * time.Millisecond)
					_, _ = (*z.sshOutput).Write([]byte("\n"))
					_ = z.flushOutput()
				}
				z.setActive(false)
				return nil
		} else if ev.kind == ZRPOS {
			// ZRPOS at EOF position (pos == file size) is likely an acknowledgment, not a retransmit request
			if ev.pos >= uint32(st.file.Size) {
				if z.log != nil && z.config != nil && z.config.DebugLevel >= LogLevelProto {
					z.log.Printf("zmodem SND: close phase received ZRPOS at EOF pos=%d (file size=%d) — treating as ACK", ev.pos, st.file.Size)
				}
				// Reset timeout and continue waiting for ZRINIT
				deadline = time.Now().Add(timeout)
			} else {
				// Peer wants more data starting at pos — resume send
				if z.log != nil && z.config != nil && z.config.DebugLevel >= LogLevelProto {
					z.log.Printf("zmodem SND: close phase received ZRPOS pos=%d — resuming data", ev.pos)
				}
				st.offset = ev.pos
				if _, err := st.file.Handle.Seek(int64(ev.pos), io.SeekStart); err != nil {
					return err
				}
				if err := z.writeHeader(ZDATA, st.offset, st.use32); err != nil {
					return err
				}
				// Stream again until EOF and try to finish once more
				if err := z.streamFileDataWithAcks(st); err != nil {
					return err
				}
				if err := z.writeZEOF(uint32(st.file.Size), st.use32); err != nil {
					return err
				}
				// Flush after ZEOF so receiver sees it immediately
				if err := z.flushOutput(); err != nil {
					return err
				}
				z.touchProgress()
				// reset timer to wait for ZRINIT/ZFIN again
				deadline = time.Now().Add(timeout)
			}
		} else if ev.kind == ZACK {
			// ignore ACK during close phase
		}
		default:
			if time.Now().After(deadline) {
				// If we saw ZRINIT, ensure we sent ZFIN at least once
				if sawZRINIT {
					_ = z.sendZFIN()
				}
				// Give up gracefully
				z.setActive(false)
				return fmt.Errorf("timeout during close handshake")
			}
			time.Sleep(25 * time.Millisecond)
		}
	}
}
