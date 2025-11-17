package zmodem

import (
	"context"
	"io"
	"log"
	"sync"
	"time"
)

// readerWithDeadline is an interface for readers that support deadlines (like net.Conn)
type readerWithDeadline interface {
	io.Reader
	SetReadDeadline(t time.Time) error
}

func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}

func max(a, b int) int {
	if a > b {
		return a
	}
	return b
}

type ZModem struct {
	// I/O streams: sshInput/sshOutput are the raw SSH (remote) streams.
	// wrappedInput/wrapperOutput allow the caller to continue using the original
	// streams by receiving pass-through bytes when no transfer is active.
	sshInput              *io.Reader
	sshOutput             *io.Writer
	wrappedInput          *io.Writer
	wrapperOutput         *io.Reader
	funcOnSendRequest     SendFunc
	funcOnReceiveRequest  ReceiveFunc
	funcOnProgress        OnProgressFunc
	funcOnSendComplete    SendCompleteFunc
	funcOnReceiveComplete ReceiveCompleteFunc
	context               *context.Context
	transferActive        bool // Set to true when a transfer is active, which prevents any terminal-related traffic interfering, such as key-presses, mouse reporting, keep-alive, etc
	log                   *log.Logger
	config                *Config
	mu                    sync.RWMutex
	closed                bool
	sendRequested         bool // ensure OnSendRequest triggers once per session
	lastProgress          time.Time
	peerCanCRC32          bool       // learned from ZRINIT flags
	recv                  *recvState // active receive state (remote sending)
	sender                *sendState // active send state (we are sending to remote rz)
}

// NewZModem creates a new ZModem filter (note the inputs here are SSH streams, also might not be correct, fix if required). The idea is
// that the user passes all their SSH traffic (like Go's SSH client) through this filter, and then the ZModem filter will handle the ZModem
// traffic.
func NewZModem(sshInput *io.Reader, sshOutput *io.Writer, wrappedInput *io.Writer, wrapperOutput *io.Reader, config *Config) *ZModem {
	z := &ZModem{
		sshInput:      sshInput,
		sshOutput:     sshOutput,
		wrappedInput:  wrappedInput,
		wrapperOutput: wrapperOutput,
		config:        config,
	}
	if z.config == nil {
		// copy default to avoid accidental sharing/mutation
		cfg := *DefaultConfig
		z.config = &cfg
	}
	return z
}

func (z *ZModem) SetLogger(l *log.Logger) {
	z.log = l
}

var DefaultConfig = &Config{
	SendTimeout:               10000,
	ReceiveTimeout:            10000,
	MaxRetries:                3,
	PacketSize:                1024,
	WindowSize:                8192,  // Send ACK request every 8KB (8 packets) for proper windowing
	UseCRC32:                  false, // Use CRC-16 for maximum compatibility with rz/sz
	ReliableFallback:          true,
	ReliableFallbackThreshold: 3,
	ProgressInterval:          300,
}

// SendFunc is called when the remote requests a file to be sent by the client.
// It should return a list of files to send.
type SendFunc func() (files []File, err error)

// ReceiveFunc is called when the remote requests a file to be received by the client.
type ReceiveFunc func(files []File) (localPath string, err error)

type SendResult struct {
	File File
	Err  error
}

type ReceiveResult struct {
	File File
}

// ReceiveCompleteFunc is called when the transfer is complete for receiving a file
type ReceiveCompleteFunc func(r ReceiveResult)

// SendCompleteFunc is called when the transfer is complete for sending a file
type SendCompleteFunc func(r SendResult)

// OnProgressFunc is called periodically to report the progress of the transfer
type OnProgressFunc func(progress int)

// Start the ZModem filter, this is expected to run in a Go routine
func (z *ZModem) Start(c *context.Context) error {
	z.context = c
	if z.log != nil && z.config != nil && z.config.DebugLevel >= LogLevelFuncs {
		z.log.Printf("zmodem: Start called")
	}

	// Launch upstream and downstream pumps controlled by transferActive flag.
	go z.downstreamLoop()
	go z.upstreamLoop()
	// Watchdog to ensure we don't hang indefinitely in active mode
	go z.watchdogLoop()
	return nil
}

// Close the ZModem filter
func (z *ZModem) Close() error {
	z.mu.Lock()
	z.closed = true
	z.mu.Unlock()
	if z.log != nil && z.config != nil && z.config.DebugLevel >= LogLevelFuncs {
		z.log.Printf("zmodem: Close called")
	}
	return nil
}

func (z *ZModem) SetOnSendRequest(f SendFunc) error {
	z.funcOnSendRequest = f
	return nil
}

func (z *ZModem) SetOnReceiveRequest(f ReceiveFunc) error {
	z.funcOnReceiveRequest = f
	return nil
}

func (z *ZModem) SetOnProgress(f func(progress int)) error {
	z.funcOnProgress = f
	return nil
}

func (z *ZModem) SetOnSendComplete(f SendCompleteFunc) error {
	z.funcOnSendComplete = f
	return nil
}

func (z *ZModem) SetOnReceiveComplete(f ReceiveCompleteFunc) error {
	z.funcOnReceiveComplete = f
	return nil
}

// helper to read-only active flag
func (z *ZModem) isActive() bool {
	z.mu.RLock()
	defer z.mu.RUnlock()
	return z.transferActive
}

func (z *ZModem) setActive(v bool) {
	z.mu.Lock()
	z.transferActive = v
	z.mu.Unlock()
}

// downstreamLoop handles remote->local data. When idle it passes through to wrappedInput (user stdout).
// It buffers to detect ZModem headers and suppresses protocol bytes from leaking to the terminal.
func (z *ZModem) downstreamLoop() {
	if z.sshInput == nil || z.wrappedInput == nil {
		return
	}
	rin := *z.sshInput
	wout := *z.wrappedInput

	buf := make([]byte, 0, 8192)
	// Use a 1KB read buffer - small enough for low latency, large enough to avoid blocking
	tmp := make([]byte, 1024)

	flushUntil := func(n int) {
		if n <= 0 {
			return
		}
		_, _ = wout.Write(buf[:n])
		buf = buf[n:]
	}

	for {
		// Stop if closed or context done
		if z.isClosed() {
			return
		}
		if z.context != nil {
			select {
			case <-(*z.context).Done():
				return
			default:
			}
		}

		// Note: SSH channels don't support SetReadDeadline, so we rely on
		// efficient buffer processing to avoid blocking

		n, err := rin.Read(tmp)
		if n > 0 {
			if z.log != nil && z.config != nil && z.config.DebugLevel >= LogLevelData {
				z.log.Printf("zmodem: read %d bytes from SSH (active=%v) data=% X", n, z.isActive(), tmp[:n])
			}
			buf = append(buf, tmp[:n]...)
		}
		if err == io.EOF {
			// flush remaining
			if !z.isActive() && len(buf) > 0 {
				_, _ = wout.Write(buf)
			}
			return
		}
		if err != nil && n == 0 {
			// transient read error or timeout; wait a bit
			time.Sleep(10 * time.Millisecond)
		}

		// Process buffer
		for {
			if len(buf) == 0 {
				break
			}
			if z.isActive() {
				// In transfer: suppress output to user, and try to detect end (very minimal for now)
				// Look for ZFIN to end session; otherwise drop data.
				if h, start, consumed, ok := ScanForHeader(buf); ok {
					if z.log != nil && z.config != nil && z.config.DebugLevel >= LogLevelData {
						z.log.Printf("zmodem: found header at start=%d consumed=%d", start, consumed)
					}
					if start > 0 {
						// Drop preamble
						buf = buf[start:]
						continue
					}
					// Consume header
					if z.log != nil && z.config != nil && z.config.DebugLevel >= LogLevelProto {
						name := kindName(h.Kind)
						if name == "0x" {
							z.log.Printf("zmodem RX header (active): kind=0x%02X p=%d F=[%02X %02X %02X %02X] consumed=%d", h.Kind, h.P(), h.F[0], h.F[1], h.F[2], h.F[3], consumed)
						} else {
							z.log.Printf("zmodem RX header (active): %s p=%d F=[%02X %02X %02X %02X] consumed=%d", name, h.P(), h.F[0], h.F[1], h.F[2], h.F[3], consumed)
						}
					}
					buf = buf[consumed:]
					z.touchProgress()
					// If we are in SEND mode, forward relevant headers to the sender state machine
					if z.sender != nil {
						switch h.Kind {
						case ZACK:
							if z.log != nil && z.config != nil && z.config.DebugLevel >= LogLevelProto {
								z.log.Printf("zmodem RX→SND event: ZACK pos=%d", h.P())
							}
							select {
							case z.sender.ackCh <- headerEvent{kind: ZACK, pos: h.P()}:
							default:
							}
						case ZRPOS:
							if z.log != nil && z.config != nil && z.config.DebugLevel >= LogLevelProto {
								z.log.Printf("zmodem RX→SND event: ZRPOS pos=%d", h.P())
							}
							select {
							case z.sender.ackCh <- headerEvent{kind: ZRPOS, pos: h.P()}:
							default:
							}
						case ZSKIP:
							if z.log != nil && z.config != nil && z.config.DebugLevel >= LogLevelProto {
								z.log.Printf("zmodem RX→SND event: ZSKIP")
							}
							select {
							case z.sender.ackCh <- headerEvent{kind: ZSKIP, pos: h.P()}:
							default:
							}
						case ZRINIT:
							if z.log != nil && z.config != nil && z.config.DebugLevel >= LogLevelProto {
								z.log.Printf("zmodem RX→SND event: ZRINIT")
							}
							select {
							case z.sender.ackCh <- headerEvent{kind: ZRINIT}:
							default:
							}
						case ZFIN:
							// Do not auto-send "OO" here; let the sender close handler respond
							if z.log != nil && z.config != nil && z.config.DebugLevel >= LogLevelProto {
								z.log.Printf("zmodem RX→SND event: ZFIN")
							}
							select {
							case z.sender.ackCh <- headerEvent{kind: ZFIN}:
							default:
							}
						}
						continue
					}
					// Minimal RECEIVE handling
					switch h.Kind {
					case ZSINIT:
						// Sender (sz) is providing ATTN sequence - parse subpacket and ACK
						if z.log != nil && z.config != nil && z.config.DebugLevel >= LogLevelProto {
							z.log.Printf("zmodem: ZSINIT received - parsing ATTN subpacket")
						}
						// Skip any trailing XON bytes from the header
						for len(buf) > 0 && (buf[0] == 0x11 || buf[0] == 0x8A) {
							buf = buf[1:]
						}
						// Parse ATTN subpacket (typically empty or just 0x00)
						_, _, consumed, ok := ParseSubpacket(buf, false) // ATTN always uses CRC16
						if !ok {
							// Need more data
							if z.log != nil && z.config != nil && z.config.DebugLevel >= LogLevelData {
								z.log.Printf("zmodem: ZSINIT subpacket incomplete, need more data")
							}
							break
						}
						buf = buf[consumed:]
						z.touchProgress()
						// Send ZACK to acknowledge
						_ = z.writeHeader(ZACK, 0, false)
						_ = z.flushOutput()
						if z.log != nil && z.config != nil && z.config.DebugLevel >= LogLevelProto {
							z.log.Printf("zmodem: sent ZACK for ZSINIT")
						}
					case ZFILE:
						// Begin a receive: parse metadata subpacket from remaining buffer
						// Use CRC type from the header (ZBIN vs ZBIN32)
						if n, err := z.beginReceive(buf, h.UseCRC32); err != nil {
							if z.log != nil {
								z.log.Printf("zmodem: beginReceive error: %v", err)
							}
						} else if n > 0 {
							buf = buf[n:]
						} else {
							// need more data
						}
					case ZDATA:
						if z.recv != nil {
							if n, progressed, err := z.handleZDATA(buf); err != nil {
								if z.log != nil {
									z.log.Printf("zmodem: handleZDATA error: %v", err)
								}
							} else {
								if progressed {
									z.touchProgress()
								}
								if n > 0 {
									buf = buf[n:]
								}
							}
						}
					case ZEOF:
						z.finishReceive(h)
					case ZFIN:
						// RECEIVE side: peer requests session close; reply with ZFIN
						if z.log != nil && z.config != nil && z.config.DebugLevel >= LogLevelProto {
							z.log.Printf("zmodem: ZFIN received — sending ZFIN response")
						}
						_ = z.sendZFIN()
						_ = z.flushOutput()
						z.touchProgress()
						// Stay in active mode to wait for "OO" from sender
					}
					continue
				}
				// Also look for OO handshake to finalize
				if len(buf) >= 2 {
					for i := 0; i+1 < len(buf); i++ {
						if buf[i] == 'O' && buf[i+1] == 'O' {
							// consume and exit active mode
							if z.log != nil && z.config != nil && z.config.DebugLevel >= LogLevelProto {
								z.log.Printf("zmodem: received 'OO' — leaving transfer mode")
							}
							if i+2 <= len(buf) {
								buf = buf[i+2:]
							} else {
								buf = buf[:0]
							}
							// Only leave active mode if we are in RECEIVE (no active sender waiting to close)
							if z.sender == nil {
								z.setActive(false)
							}
							break
						}
					}
				}
				// If buffer grows too big without headers, trim it
				if len(buf) > 65536 {
					buf = buf[:0]
				}
				// No header found - skip to next potential header start (ZPAD byte)
				// This is much faster than dropping 1 byte at a time through debug output
				nextZPAD := -1
				for i := 1; i < len(buf); i++ { // Start at 1 to skip current byte
					if buf[i] == ZPAD {
						nextZPAD = i
						break
					}
				}
				if nextZPAD > 0 {
					// Found ZPAD ahead - skip all garbage before it
					if z.log != nil && z.config != nil && z.config.DebugLevel >= LogLevelData {
						z.log.Printf("zmodem: skipping %d garbage bytes to next ZPAD at index %d", nextZPAD, nextZPAD)
					}
					buf = buf[nextZPAD:]
					continue
				}
				// No ZPAD found in buffer
				if len(buf) < 32 {
					// Small buffer, might be incomplete - read more
					if z.log != nil && z.config != nil && z.config.DebugLevel >= LogLevelData {
						z.log.Printf("zmodem: no ZPAD found, buffer small (%d bytes), reading more", len(buf))
					}
					break
				}
				// Large buffer with no ZPAD - keep only last 32 bytes (might be incomplete header)
				// and read more data
				if z.log != nil && z.config != nil && z.config.DebugLevel >= LogLevelData {
					z.log.Printf("zmodem: no ZPAD in %d bytes, keeping last 32 and reading more", len(buf))
				}
				buf = buf[len(buf)-32:]
				break
			}

			// Idle: try to find a header start
			if h, start, consumed, ok := ScanForHeader(buf); ok {
				// Pass through any text before the header
				flushUntil(start)
				if z.log != nil && z.config != nil && z.config.DebugLevel >= LogLevelProto {
					name := kindName(h.Kind)
					if name == "0x" {
						z.log.Printf("zmodem RX header: kind=0x%02X p=%d (consumed %d) — entering transfer mode", h.Kind, h.P(), consumed)
					} else if h.Kind == ZRINIT {
						z.log.Printf("zmodem RX header: %s flags=%s (consumed %d) — entering transfer mode", name, zrinitFlagsString(h), consumed)
					} else {
						z.log.Printf("zmodem RX header: %s p=%d (consumed %d) — entering transfer mode", name, h.P(), consumed)
					}
				}
				// Switch to active and drop the header from user output
				z.setActive(true)
				z.touchProgress()
				buf = buf[consumed:]

				// Minimal reaction: if remote is running `rz`, it should send ZRINIT first.
				// Trigger OnSendRequest so the app can prompt for files to send.
				if h.Kind == ZRINIT {
					// Capture peer capabilities (CANFC32 etc.) from F0/F1
					z.mu.Lock()
					// F0 is h.F[3] (see frames.go comments); CANFC32 lives in F0
					z.peerCanCRC32 = (h.F[3] & CANFC32) != 0
					z.mu.Unlock()
					z.mu.Lock()
					already := z.sendRequested
					z.sendRequested = true
					z.mu.Unlock()
					if !already && z.funcOnSendRequest != nil {
						go func() {
							if z.log != nil && z.config != nil && z.config.DebugLevel >= LogLevelFuncs {
								z.log.Printf("zmodem: ZRINIT received — invoking OnSendRequest callback (flags=%s)", zrinitFlagsString(h))
							}
							files, err := z.funcOnSendRequest()
							if err != nil || len(files) == 0 {
								// user canceled; send ZFIN to politely end rz and restore shell
								_ = z.sendZFIN()
								z.setActive(false)
								if z.log != nil && z.config != nil && z.config.DebugLevel >= LogLevelFuncs {
									z.log.Printf("zmodem: send canceled — sent ZFIN, pass-through restored")
								}
								return
							}
							// Start actual send flow (stream file)
							sendErr := z.sendFiles(files)
							if sendErr != nil {
								if z.log != nil {
									z.log.Printf("zmodem: send error: %v", sendErr)
								}
							}

							// After file send completes (or errors like ZSKIP), close the session properly
							// In batch mode, after ZSKIP the sender should immediately send ZFIN (no more files)
							// The receiver doesn't send another ZRINIT at this point
							if err := z.closeSessionAfterSend(sendErr); err != nil {
								if z.log != nil && z.config != nil && z.config.DebugLevel >= LogLevelProto {
									z.log.Printf("zmodem: close session error: %v", err)
								}
							}

							// Clean up sender state now that we're done
							z.mu.Lock()
							z.sender = nil
							z.mu.Unlock()
							// End transfer mode when done
							z.setActive(false)
							if z.log != nil && z.config != nil && z.config.DebugLevel >= LogLevelFuncs {
								z.log.Printf("zmodem: send flow complete — pass-through restored")
							}
						}()
					}
				}
				// Handle ZRQINIT: sender (`sz`) is requesting us to announce receiver capabilities
				if h.Kind == ZRQINIT {
					if z.log != nil && z.config != nil && z.config.DebugLevel >= LogLevelProto {
						z.log.Printf("zmodem: ZRQINIT received — sending ZRINIT with our capabilities")
					}
					// Send ZRINIT HEX header with our receiver capabilities
					// F0 (h.F[3]): CANFDX, CANOVIO, CANFC32
					// F1 (h.F[2]): ESCCTL if needed
					capabilities := CANFDX | CANOVIO | CANFC32
					hResp := Header{Kind: ZRINIT}
					hResp.F[3] = capabilities // F0
					hResp.F[2] = 0            // F1
					hResp.F[1] = 0            // ZP0 (buffer size, not critical)
					hResp.F[0] = 0            // ZP1
					pkt := hResp.EncodeHex()
					if z.sshOutput != nil {
						_, _ = (*z.sshOutput).Write(pkt)
						_ = z.flushOutput()
					}
					z.touchProgress()
					// Sender will follow with ZFILE; stay in active mode to receive it
				}
				continue
			}
		// No header yet: flush everything
		// We only suppress output during active transfers (handled above)
		// In idle mode, pass through all data immediately - even if it contains "*"
		// Real ZModem headers will be caught by ScanForHeader above
		flushUntil(len(buf))
		break
		}
	}
}

// upstreamLoop handles local->remote data (user typing). It pauses forwarding while a transfer is active
// to avoid contaminating the protocol stream.
func (z *ZModem) upstreamLoop() {
	if z.wrapperOutput == nil || z.sshOutput == nil {
		return
	}
	rin := *z.wrapperOutput // user stdin
	wout := *z.sshOutput    // remote stdin
	tmp := make([]byte, 2048)

	for {
		if z.isClosed() {
			return
		}
		if z.context != nil {
			select {
			case <-(*z.context).Done():
				return
			default:
			}
		}
		// If active, just wait and poll
		if z.isActive() {
			time.Sleep(25 * time.Millisecond)
			continue
		}
		// Not active: read from user and write to remote
		n, err := rin.Read(tmp)
		if n > 0 {
			_, _ = wout.Write(tmp[:n])
		}
		if err == io.EOF {
			return
		}
		if err != nil {
			time.Sleep(10 * time.Millisecond)
		}
	}
}

func (z *ZModem) isClosed() bool {
	z.mu.RLock()
	defer z.mu.RUnlock()
	return z.closed
}

// touchProgress marks activity for watchdog timing
func (z *ZModem) touchProgress() {
	z.mu.Lock()
	z.lastProgress = time.Now()
	z.mu.Unlock()
}

// flushOutput flushes the output buffer if the underlying writer supports it.
// This is critical for ZCRCQ/ZCRCW packets that expect immediate responses.
func (z *ZModem) flushOutput() error {
	if z.sshOutput == nil {
		return nil
	}
	// Get the actual writer from the pointer-to-interface
	w := *z.sshOutput

	// Check if the underlying concrete writer implements Flush() method
	// Many buffered writers (like bufio.Writer, SSH pipes) have Flush()
	type flusher interface {
		Flush() error
	}
	if f, ok := w.(flusher); ok {
		if z.log != nil && z.config != nil && z.config.DebugLevel >= LogLevelData {
			z.log.Printf("zmodem: flushing output buffer")
		}
		return f.Flush()
	}
	// No Flush method available - writer is unbuffered or doesn't support explicit flush
	if z.log != nil && z.config != nil && z.config.DebugLevel >= LogLevelData {
		z.log.Printf("zmodem: writer doesn't support Flush() - type=%T", w)
	}
	return nil
}

// watchdogLoop ensures we clear active mode if nothing progresses for ReceiveTimeout
func (z *ZModem) watchdogLoop() {
	t := time.NewTicker(500 * time.Millisecond)
	defer t.Stop()
	for {
		if z.isClosed() {
			return
		}
		<-t.C
		if !z.isActive() {
			continue
		}
		z.mu.RLock()
		last := z.lastProgress
		rt := z.config.ReceiveTimeout
		z.mu.RUnlock()
		if rt <= 0 {
			continue
		}
		if !last.IsZero() && time.Since(last) > time.Duration(rt)*time.Millisecond {
			if z.log != nil && z.config != nil && z.config.DebugLevel >= LogLevelFuncs {
				z.log.Printf("zmodem: watchdog timeout — initiating cancel sequence")
			}
			_ = z.cancelAndClose()
		}
	}
}

// sendZFIN transmits a ZFIN hex header to politely close session
func (z *ZModem) sendZFIN() error {
	if z.sshOutput == nil {
		return nil
	}
	h := Header{Kind: ZFIN}
	pkt := h.EncodeHex()
	if z.log != nil && z.config != nil && z.config.DebugLevel >= LogLevelProto {
		z.log.Printf("zmodem TX header: ZFIN (hex)")
	}
	_, err := (*z.sshOutput).Write(pkt)
	if err != nil {
		return err
	}
	// Flush after ZFIN so receiver sees it immediately and can respond
	if err := z.flushOutput(); err != nil {
		return err
	}
	z.touchProgress()
	return nil
}

// sendZABORT transmits a ZABORT hex header to abort the session
func (z *ZModem) sendZABORT() error {
	if z.sshOutput == nil {
		return nil
	}
	h := Header{Kind: ZABORT}
	pkt := h.EncodeHex()
	if z.log != nil && z.config != nil && z.config.DebugLevel >= LogLevelProto {
		z.log.Printf("zmodem TX header: ZABORT (hex)")
	}
	_, err := (*z.sshOutput).Write(pkt)
	if err == nil {
		z.touchProgress()
	}
	return err
}

// sendCancelSequence writes the traditional CAN×8 sequence used by many ZModem implementations to abort quickly.
func (z *ZModem) sendCancelSequence() error {
	if z.sshOutput == nil {
		return nil
	}
	// CAN is 0x18; reuse ZDLE constant which equals CAN in ZModem
	seq := []byte{ZDLE, ZDLE, ZDLE, ZDLE, ZDLE, ZDLE, ZDLE, ZDLE}
	_, err := (*z.sshOutput).Write(seq)
	if err == nil {
		z.touchProgress()
	}
	if z.log != nil && z.config != nil && z.config.DebugLevel >= LogLevelProto {
		z.log.Printf("zmodem TX cancel sequence: CAN×8")
	}
	return err
}

// cancelAndClose performs a robust abort: CAN×8, then ZABORT and ZFIN, and exits active mode.
func (z *ZModem) cancelAndClose() error {
	_ = z.sendCancelSequence()
	_ = z.sendZABORT()
	_ = z.sendZFIN()
	// Best-effort: do not wait indefinitely; restore pass-through now
	z.setActive(false)
	return nil
}

// closeSessionAfterSend handles the session close sequence after file transfer.
// After a successful transfer, it waits for ZRINIT (receiver asking for more files).
// After an error like ZSKIP, it immediately sends ZFIN (no more files).
func (z *ZModem) closeSessionAfterSend(sendErr error) error {
	z.mu.RLock()
	st := z.sender
	z.mu.RUnlock()

	if st == nil {
		// No sender state, just send ZFIN anyway
		if z.log != nil && z.config != nil && z.config.DebugLevel >= LogLevelProto {
			z.log.Printf("zmodem: closeSessionAfterSend - no sender state, sending ZFIN")
		}
		_ = z.sendZFIN()
		time.Sleep(200 * time.Millisecond)
		return nil
	}

	// After ZSKIP or other errors, send ZFIN immediately (no more files)
	// Per ZModem spec: after ZSKIP, sender should send ZFILE (next file) or ZFIN (done)
	if sendErr != nil {
		if z.log != nil && z.config != nil && z.config.DebugLevel >= LogLevelProto {
			z.log.Printf("zmodem: closeSessionAfterSend - send failed, sending ZFIN immediately")
		}
		_ = z.sendZFIN()
		// Wait for receiver to acknowledge with ZFIN
		return z.waitForFinalZFIN(st)
	}

	// After successful transfer, wait for ZRINIT (receiver asking for more files)
	// Give receiver plenty of time to process ZEOF and respond
	timeout := 10 * time.Second
	deadline := time.Now().Add(timeout)

	for {
		select {
		case ev := <-st.ackCh:
			if ev.kind == ZRINIT {
				if z.log != nil && z.config != nil && z.config.DebugLevel >= LogLevelProto {
					z.log.Printf("zmodem: closeSessionAfterSend - received ZRINIT after success, sending ZFIN")
				}
				// Send ZFIN to indicate no more files
				_ = z.sendZFIN()
				// Wait for ZFIN response
				return z.waitForFinalZFIN(st)
			}
			if ev.kind == ZFIN {
				// Already got ZFIN, just respond
				if z.log != nil && z.config != nil && z.config.DebugLevel >= LogLevelProto {
					z.log.Printf("zmodem: closeSessionAfterSend - received ZFIN, sending OO")
				}
				if z.sshOutput != nil {
					// Send "OO" followed by newline and carriage return to help rz exit
					_, _ = (*z.sshOutput).Write([]byte("OO\r\n"))
					_ = z.flushOutput()
					// Send an extra newline to help trigger rz exit
					time.Sleep(50 * time.Millisecond)
					_, _ = (*z.sshOutput).Write([]byte("\n"))
					_ = z.flushOutput()
				}
				return nil
			}
		default:
			if time.Now().After(deadline) {
				// Didn't get ZRINIT, send ZFIN anyway
				if z.log != nil && z.config != nil && z.config.DebugLevel >= LogLevelProto {
					z.log.Printf("zmodem: closeSessionAfterSend - timeout waiting for ZRINIT, sending ZFIN")
				}
				_ = z.sendZFIN()
				time.Sleep(200 * time.Millisecond)
				return nil
			}
			// Touch progress to prevent watchdog timeout while waiting for ZRINIT
			z.touchProgress()
			time.Sleep(50 * time.Millisecond)
		}
	}
}

// waitForFinalZFIN waits for peer to respond with ZFIN after we send ZFIN
func (z *ZModem) waitForFinalZFIN(st *sendState) error {
	timeout := 3 * time.Second
	deadline := time.Now().Add(timeout)

	for {
		select {
		case ev := <-st.ackCh:
			if ev.kind == ZFIN {
				if z.log != nil && z.config != nil && z.config.DebugLevel >= LogLevelProto {
					z.log.Printf("zmodem: received ZFIN response, sending OO")
				}
				if z.sshOutput != nil {
					// Send "OO" followed by newline and carriage return to help rz exit
					_, _ = (*z.sshOutput).Write([]byte("OO\r\n"))
					_ = z.flushOutput()
					// Send an extra newline to help trigger rz exit
					time.Sleep(50 * time.Millisecond)
					_, _ = (*z.sshOutput).Write([]byte("\n"))
					_ = z.flushOutput()
				}
				// Give a brief moment for the OO to be sent before returning
				time.Sleep(100 * time.Millisecond)
				return nil
			}
			// Ignore other frame types at this point
		default:
			if time.Now().After(deadline) {
				if z.log != nil && z.config != nil && z.config.DebugLevel >= LogLevelProto {
					z.log.Printf("zmodem: timeout waiting for final ZFIN (rz may have quit already)")
				}
				// Timeout is acceptable - rz may have already exited
				return nil
			}
			// Touch progress to prevent watchdog timeout while waiting for ZFIN
			z.touchProgress()
			time.Sleep(50 * time.Millisecond)
		}
	}
}

// zrinitFlagsString renders ZRINIT capability flags for logging convenience.
func zrinitFlagsString(h Header) string {
	// F0 is h.F[3], F1 is h.F[2]
	f0 := h.F[3]
	f1 := h.F[2]
	names := []string{}
	if (f0 & CANFDX) != 0 {
		names = append(names, "CANFDX")
	}
	if (f0 & CANOVIO) != 0 {
		names = append(names, "CANOVIO")
	}
	if (f0 & CANBRK) != 0 {
		names = append(names, "CANBRK")
	}
	if (f0 & CANCRY) != 0 {
		names = append(names, "CANCRY")
	}
	if (f0 & CANLZW) != 0 {
		names = append(names, "CANLZW")
	}
	if (f0 & CANFC32) != 0 {
		names = append(names, "CANFC32")
	}
	if (f1 & ESCCTL) != 0 {
		names = append(names, "ESCCTL")
	}
	if (f1 & ESC8) != 0 {
		names = append(names, "ESC8")
	}
	if len(names) == 0 {
		return "-"
	}
	// join without importing strings to keep dependencies minimal
	out := names[0]
	for i := 1; i < len(names); i++ {
		out += "," + names[i]
	}
	return out
}
