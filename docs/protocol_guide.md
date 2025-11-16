# Zmodem Protocol Guide

A comprehensive guide to understanding and working with the Zmodem file transfer protocol.

## Table of Contents

- [Protocol Overview](#protocol-overview)
- [Frame Structure](#frame-structure)
- [Header Formats](#header-formats)
- [ZDLE Encoding](#zdle-encoding)
- [Frame Types](#frame-types)
- [Session Flow](#session-flow)
- [Error Handling](#error-handling)
- [Security Considerations](#security-considerations)
- [Implementation Tips](#implementation-tips)
- [Common Patterns](#common-patterns)

## Protocol Overview

Zmodem is a second-generation, streaming file transfer protocol designed for high-throughput transfers over serial links and SSH connections. Unlike its predecessors Xmodem and Ymodem, Zmodem employs:

- **Streaming Architecture**: Continuous data transfer with intelligent windowing
- **Variable-Length Frames**: Dynamic frame sizes instead of fixed blocks
- **Data Transparency**: ZDLE encoding handles binary data safely
- **Error Recovery**: Resume from last confirmed good position
- **Batch Transfers**: Multiple files in a single session
- **Protocol Compliance**: Full adherence to specification for compatibility

### Key Advantages

1. **High Performance**: Streaming eliminates wait times between blocks
2. **Robust Recovery**: Resume capability minimizes retransmission
3. **Binary Safety**: ZDLE encoding prevents data corruption
4. **Flexible Operation**: Works over various link types
5. **Batch Support**: Transfer multiple files efficiently

## Frame Structure

All Zmodem communication occurs through frames, each consisting of:

```
┌─────────────┬──────────────────────┬──────────────────┐
│   Header    │   Data Subpackets    │      CRC         │
│             │                      │                  │
│ 7-11 bytes  │   0-N bytes          │   2 or 4 bytes   │
└─────────────┴──────────────────────┴──────────────────┘
```

### Header Components

- **Start Sequence**: Identifies frame type (ZBIN, ZBIN32, ZHEX)
- **Frame Type**: 1 byte identifying the frame purpose
- **Position/Flags**: 4 bytes (P0-P3 or F0-F3)
- **CRC**: 2 bytes (16-bit) or 4 bytes (32-bit)

### Data Subpackets

- **FrameEnd Marker**: Indicates subpacket completion
- **Data**: Variable-length payload
- **Multiple Subpackets**: A frame can contain multiple data subpackets

## Header Formats

Zmodem supports three header formats for different link characteristics:

### 1. Binary Header (16-bit CRC)

Used for 8-bit clean links with maximum performance.

```
Byte:  0     1     2     3     4     5     6     7     8     9
       ZPAD  ZDLE  ZBIN  Type  P0    P1    P2    P3    CRC1  CRC2
       0x2A  0x18  0x41  0x04  xx    xx    xx    xx    yy    zz
```

**Characteristics:**
- Fastest processing
- Compact encoding
- Requires 8-bit clean link
- ZDLE encoding for all header bytes

### 2. Binary Header (32-bit CRC)

Enhanced integrity for critical transfers.

```
Byte:  0     1     2     3     4     5     6     7     8     9    10   11
       ZPAD  ZDLE  ZBIN32 Type  P0    P1    P2    P3    CRC1  CRC2  CRC3 CRC4
       0x2A  0x18  0x43   0x04  xx    xx    xx    xx    yy    zz    aa   bb
```

**Characteristics:**
- Stronger error detection
- Same performance as 16-bit
- Requires CANFC32 capability
- Recommended for sensitive data

### 3. Hex Header

Required for non-8-bit clean links.

```
Bytes: 0-3    4-5    6-13    14-17   18-20
       ZPAD   Type   P0-P3   CRC     Trailer
       PADPAD ZHEX   Hex     Hex     CRLFXON
       ZPAD   04     00000000 1234   0D8A11
```

**Characteristics:**
- Printable ASCII encoding
- Works over constrained links
- Built-in flow control (CR/LF/XON)
- Easier debugging

## ZDLE Encoding

ZDLE (Zmodem Data Link Escape) ensures data transparency by escaping special characters.

### ZDLE Character
- **ASCII**: CAN (0x18)
- **Purpose**: Escape sequence indicator
- **Self-escape**: ZDLE, ZDLEE (0x18, 0x58)

### Escape Rules

#### Standard Escaping
```go
// Always escape ZDLE itself
ZDLE → ZDLE, ZDLEE (0x18, 0x58)

// Control characters
0x10 (DLE) → ZDLE, 0x50
0x11 (XON) → ZDLE, 0x51
0x13 (XOFF) → ZDLE, 0x53

// Conditional escaping
0x0D (CR) → ZDLE, 0x4D  (when 0x8D)
0x40 (@)  → ZDLE, 0x00  (when 0xC0)
```

#### ESCCTL Mode
When ESCCTL is negotiated, escape all control characters:

```go
// Escape all control characters
if (byte & 0x60) == 0 {  // Control character
    ZDLE, (byte ^ 0x40)
}
```

### Receiver Decoding
```go
func decodeZDLE(data []byte) []byte {
    var result []byte
    var escapeNext bool
    
    for _, b := range data {
        if b == ZDLE {
            escapeNext = true
            continue
        }
        
        if escapeNext {
            result = append(result, b^0x40)
            escapeNext = false
        } else {
            result = append(result, b)
        }
    }
    
    return result
}
```

## Frame Types

### Session Control Frames

#### ZRQINIT (0x00) - Request Receiver Init
```
Direction: Sender → Receiver
Purpose:   Initialize session
Payload:   None or ZCOMMAND indicator
```

#### ZRINIT (0x01) - Receiver Init Response
```
Direction: Receiver → Sender
Purpose:   Advertise capabilities
Payload:   Capability flags in F0-F1
           Buffer size in ZP0-ZP1

Capabilities:
- CANFDX:  Full duplex support
- CANOVIO: Overlapped I/O
- CANBRK:  Break signal support
- CANCRY:  Decryption capability
- CANLZW:  Compression support
- CANFC32: 32-bit CRC support
- ESCCTL:  Escape control characters
- ESC8:    Escape 8-bit characters
```

#### ZSINIT (0x02) - Sender Init
```
Direction: Sender → Receiver
Purpose:   Transmit sender capabilities
Payload:   ZCRCW subpacket with Attn sequence (max 32 bytes)

Attn:  Receiver attention sequence for interrupts
       e.g., "\x03" (Ctrl-C) or break signal
```

#### ZACK (0x03) - Acknowledge
```
Direction: Either → Either
Purpose:   Acknowledge various frames
Payload:   File offset in P0-P3 (LE)
           Challenge response for ZCHALLENGE
```

### File Transfer Frames

#### ZFILE (0x04) - File Information
```
Direction: Sender → Receiver
Purpose:   Introduce file and metadata
Payload:   ZCRCW subpacket containing:
           - Pathname (null-terminated)
           - Length (decimal string, optional)
           - Modification date (octal seconds since epoch)
           - Mode (octal file mode)
           - Serial number, files remaining, etc.

Options in F0-F3:
ZF0: Conversion options
  - ZCBIN: Binary transfer (no conversion)
  - ZCNL: Convert end-of-line
  - ZCRECOV: Resume interrupted transfer

ZF1: Management options
  - Various overwrite/append policies

ZF2: Transport options
  - ZTLZW: Lempel-Ziv compression
  - ZTCRYPT: Encryption
  - ZTRLE: Run-length encoding

ZF3: Extended options
  - ZTSPARS: Sparse file handling
```

#### ZSKIP (0x05) - Skip File
```
Direction: Receiver → Sender
Purpose:   Skip current file in batch transfer
Payload:   None
```

#### ZRPOS (0x09) - Resume Position
```
Direction: Receiver → Sender
Purpose:   Resume transfer from specific offset
Payload:   Resume offset in P0-P3 (little-endian)

Usage:
- Start transfer: ZRPOS with offset 0
- Resume transfer: ZRPOS with last good offset
- Error recovery: ZRPOS with offset after error
```

#### ZDATA (0x0A) - Data Transfer
```
Direction: Sender → Receiver
Purpose:   Transfer file data
Payload:   Current file offset in P0-P3 (LE)
           One or more data subpackets

FrameEnd Markers:
- ZCRCE (0x48): Last subpacket, no response
- ZCRCG (0x49): Non-stop, no response unless error
- ZCRCQ (0x4A): Query, wait for ZACK
- ZCRCW (0x4B): Wait for response before continuing
```

#### ZEOF (0x0B) - End of File
```
Direction: Sender → Receiver
Purpose:   Signal file completion
Payload:   Final file offset in P0-P3 (LE)

Verification:
- Receiver compares offset with expected EOF
- Mismatch triggers ZRPOS for resend
```

### Error and Control Frames

#### ZNAK (0x06) - Negative Acknowledge
```
Direction: Receiver → Sender
Purpose:   Indicate header error
Payload:   None
Usage:
- Corrupted header detected
- Request header retransmission
```

#### ZABORT (0x07) - Abort Batch
```
Direction: Receiver → Sender
Purpose:   Terminate batch transfer
Payload:   None
Usage:
- User cancellation
- Critical error
- Permission denied
```

#### ZFIN (0x08) - Finish Session
```
Direction: Sender → Receiver
Purpose:   End session
Payload:   None
Sequence:
1. Sender → ZFIN
2. Receiver → ZFIN
3. Sender → "OO" (Over and Out)
4. Both parties exit
```

#### ZFERR (0x0C) - File Error
```
Direction: Either → Either
Purpose:   Report file I/O error
Payload:   None
Usage:
- Read/write failures
- Permission errors
- Disk full conditions
```

### Security and Extended Frames

#### ZCHALLENGE (0x0E) - Security Challenge
```
Direction: Receiver → Sender
Purpose:   Security verification
Payload:   32-bit random number in P0-P3

Security:
- Prevents accidental command execution
- Validates sender identity
- Used with sensitive operations
```

#### ZCOMMAND (0x12) - Execute Command
```
Direction: Sender → Receiver
Purpose:   Execute remote command
Payload:   ZCRCW subpacket with command string
Options:
- ZCACK1: Wait for ZACK before executing

Security:
- Requires ZCHALLENGE/ZACK verification
- Dangerous capability - use carefully
```

## Session Flow

### Complete Session Timeline

```
Sender                          Receiver
   |                               |
   |--- ZRQINIT ------------------>|  Session init
   |<-- ZRINIT --------------------|  Capability exchange
   |                               |
   |--- ZSINIT (Attn) ------------>|  Sender init
   |<-- ZACK ----------------------|  Acknowledge
   |                               |
   |--- ZFILE (metadata) --------->|  File introduction
   |<-- ZRPOS (offset=0) ---------|  Start transfer
   |                               |
   |--- ZDATA (offset=0) --------->|  Begin data transfer
   |    + subpackets...            |
   |                               |
   |<-- ZACK/ZRPOS ---------------|  Flow control/recovery
   |                               |
   |--- ZDATA (offset=N) --------->|  Continue transfer
   |    + subpackets...            |
   |                               |
   |<-- ZACK ----------------------|  Final acknowledgment
   |                               |
   |--- ZEOF (offset=final) ------>|  File complete
   |<-- ZRINIT (next) or ZRPOS ----|  Next file or correction
   |                               |
   |--- ZFIN ---------------------->|  Session end
   |<-- ZFIN ----------------------|
   |--- "OO" ---------------------->|  Clean shutdown
```

### State Machine

```go
type SessionState int

const (
    StateIdle         SessionState = iota  // Waiting for connection
    StateInit                            // Initializing session
    StateNegotiating                     // Capability negotiation
    StateFileIntro                       // Sending file info
    StateDataTransfer                    // Active file transfer
    StateFileComplete                    // File transfer done
    StateSessionEnd                      // Ending session
)

type StateMachine struct {
    currentState SessionState
    sender       bool
    capabilities Capability
    filePosition uint32
}
```

### Normal Transfer Flow

1. **Connection Setup**
   - Sender sends ZRQINIT
   - Receiver responds with ZRINIT (capabilities)
   - Optional: ZCHALLENGE/ZACK for security

2. **Transfer Preparation**
   - Sender sends ZSINIT (attention sequence)
   - Receiver acknowledges with ZACK

3. **File Introduction**
   - Sender sends ZFILE with metadata
   - Receiver decides to accept, skip, or request changes

4. **Data Transfer**
   - Receiver sends ZRPOS with start offset
   - Sender sends ZDATA with subpackets
   - Flow control via ZACK/ZRPOS

5. **Completion**
   - Sender sends ZEOF with final offset
   - Receiver verifies and accepts or requests correction

6. **Session End**
   - Sender sends ZFIN
   - Receiver responds with ZFIN
   - Sender sends "OO" and exits

## Error Handling

### Common Error Conditions

#### Header Corruption
```
Detection: CRC mismatch in header
Response:  Send ZNAK
Recovery:  Resend header with same position/offset
```

#### Data Corruption
```
Detection: CRC mismatch in data subpacket
Response:  Send Attn sequence + ZRPOS (last good offset)
Recovery:  Sender resets to specified offset and resends
```

#### Timeout Errors
```
Detection: No response within timeout period
Response:  Resend last frame or send ZNAK
Recovery:  Increase timeout or check network
```

#### Protocol Violations
```
Detection: Unexpected frame sequence
Response:  Send ZNAK or ZABORT
Recovery:  Reset session or abort transfer
```

### Recovery Strategies

#### Resume Mechanism
```go
// Receiver detects error
func (r *Receiver) handleError(err error) {
    lastGoodOffset := r.getLastGoodOffset()
    
    // Send attention sequence
    r.sendAttention()
    
    // Request resumption
    r.sendZRPOS(lastGoodOffset)
}
```

#### Attention Sequence
```go
// Sender responds to attention
func (s *Sender) handleAttention() {
    // Clear output buffers
    s.clearBuffers()
    
    // Wait for correction
    s.waitForCorrection()
}
```

## Security Considerations

### Challenge-Response Authentication

```go
// Receiver generates challenge
challenge := generateRandom32bit()
receiver.sendZCHALLENGE(challenge)

// Sender echoes challenge
sender.receiveChallenge()
sender.sendZACK(challenge)

// Receiver verifies response
if sender.ack == challenge {
    // Authentication successful
    proceedWithTransfer()
} else {
    // Authentication failed
    abortTransfer()
}
```

### Secure Transfer Practices

1. **Verify Capabilities**: Check CANFC32 for strong CRC
2. **Use Challenge-Response**: Prevent unauthorized access
3. **Validate File Paths**: Prevent directory traversal
4. **Monitor Transfer**: Log all activities
5. **Encrypt Sensitive Data**: Use ZTCRYPT option

## Implementation Tips

### Performance Optimization

#### Buffer Sizing
```go
// For high-throughput links
const (
    BufferSize       = 256 * 1024  // Large buffers
    DetectionDepth   = 2048        // Deep scanning
    FlushInterval    = 10 * time.Millisecond
)

// For low-latency links
const (
    BufferSize       = 8 * 1024    // Small buffers
    DetectionDepth   = 512         // Fast detection
    FlushInterval    = 100 * time.Microsecond
)
```

#### Pipeline Management
```go
type Pipeline struct {
    readChan    chan []byte
    processChan chan Frame
    writeChan   chan []byte
    
    maxQueueSize int
    backpressure bool
}
```

### Memory Management

#### Circular Buffers
```go
type CircularBuffer struct {
    data   []byte
    start  int
    end    int
    size   int
    mutex  sync.RWMutex
}

func (b *CircularBuffer) Write(data []byte) error {
    b.mutex.Lock()
    defer b.mutex.Unlock()
    
    for len(data) > 0 {
        available := b.availableSpace()
        if available == 0 {
            return ErrBufferFull
        }
        
        toWrite := min(len(data), available)
        b.writeInternal(data[:toWrite])
        data = data[toWrite:]
    }
    
    return nil
}
```

#### Object Pooling
```go
var framePool = sync.Pool{
    New: func() interface{} {
        return &Frame{
            Header: Header{},
            Data:   make([]byte, 0, 1024),
        }
    },
}

func getFrame() *Frame {
    return framePool.Get().(*Frame)
}

func putFrame(frame *Frame) {
    frame.Reset()
    framePool.Put(frame)
}
```

## Common Patterns

### Frame Parsing Pattern
```go
func parseFrame(data []byte) (*Frame, error) {
    // Check minimum length
    if len(data) < 9 {
        return nil, ErrFrameTooShort
    }
    
    // Check start sequence
    if data[0] != ZPAD {
        return nil, ErrInvalidStart
    }
    
    // Parse header format
    format, err := parseHeaderFormat(data)
    if err != nil {
        return nil, err
    }
    
    // ZDLE decode header
    headerData := zdleDecode(data[3:])
    
    // Validate CRC
    if !validateCRC(headerData, data[len(data)-2:]) {
        return nil, ErrInvalidCRC
    }
    
    return buildFrame(headerData, format)
}
```

### State Validation Pattern
```go
func (sm *StateMachine) canSend(frameType FrameType) bool {
    switch sm.currentState {
    case StateIdle:
        return frameType == ZRQINIT
    case StateInit:
        return frameType == ZSINIT || frameType == ZFILE
    case StateDataTransfer:
        return frameType == ZDATA || frameType == ZEOF
    case StateSessionEnd:
        return frameType == ZFIN
    default:
        return false
    }
}
```

### Flow Control Pattern
```go
func (s *Sender) handleDataTransfer() {
    for {
        // Send data subpacket
        subpacket := s.buildSubpacket()
        
        // Choose frameend based on flow control needs
        frameend := s.chooseFrameEnd()
        
        // Send subpacket
        if err := s.sendSubpacket(subpacket, frameend); err != nil {
            return err
        }
        
        // Handle flow control
        if frameend == ZCRCW || frameend == ZCRCQ {
            if err := s.waitForAck(); err != nil {
                return err
            }
        }
    }
}
```

---

This guide provides the foundation for understanding and implementing Zmodem protocol handling. For specific implementation details, refer to the [API Documentation](api.md) and [Examples](examples/).