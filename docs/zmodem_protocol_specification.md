# Zmodem File Transfer Protocol: Comprehensive Technical Specification and Implementation Guide

## Executive Summary and Scope

Zmodem is a second-generation, streaming file transfer protocol designed to deliver high throughput and robust error recovery over serial links and terminal sessions. Unlike its predecessors Xmodem and Ymodem, Zmodem employs variable-length frames, a transparent link-escape mechanism, and continuous streaming with intelligent windowing and interrupt handling. These architectural choices enable it to operate efficiently in the presence of link delays and transient errors, while retaining compatibility with systems constrained by XON/XOFF flow control and non–8-bit-clean environments through an alternative hex-encoded framing mode.

This report provides a rigorous, implementation-focused specification of Zmodem. It covers protocol history and lineage, detailed frame structures (binary and hex headers), link-escape encoding (ZDLE), data subpacket formats, session flows and state machines, CRC selection and computation, file metadata encoding, SSH integration considerations (including zssh), and error handling and recovery mechanisms. It concludes with security, compatibility, and debugging guidance.

Methodology and sources: This specification synthesizes and codifies the canonical descriptions of Zmodem by Chuck Forsberg and subsequent implementer documentation. It relies primarily on the original protocol description, practical implementer notes, and CRC standards to ensure byte-level accuracy and correct integration into modern systems and toolchains.[^1][^2][^4][^7][^8]

Information gaps acknowledged: The protocol has no modern IETF RFC. Some legacy frame types (e.g., ZRSID) are rarely referenced in surviving primary sources. A canonical list of ESCCTL escape rules across all variants is inconsistent across implementers. The formal mapping of Zmodem frames into SSH channel data is not standardized beyond what implementers document. Where such gaps exist, this report uses widely accepted interpretations from implementer documentation and source-derived definitions.[^2][^4]



## Protocol Overview and History

Zmodem was created by Chuck Forsberg in 1986 to address the throughput and robustness limitations of the then-dominant Xmodem and Ymodem protocols. Its design optimized for file transfers across buffered modems, timesharing systems, and packet-switched networks, where line hits and reverse-channel latency degrade performance of stop-and-wait protocols. Zmodem introduced continuous streaming (using the file as a window), rapid error recovery through resume points, and transparent handling of binary data via link escaping.[^1][^2][^15]

Compared to Xmodem and Ymodem, Zmodem eliminated the fixed 128- or 1024-byte block structure in favor of frames composed of a header followed by zero or more variable-length data subpackets. It added management features (such as conversion options, resume support, and batch transfers), security measures (challenge-response), and an optional 32-bit frame check sequence for stronger error detection.[^1][^2]

Today, Zmodem remains in active use within terminal emulation software and SSH-based tools. Many terminal clients and server-side hosts support rz/sz for interactive file transfers within established sessions, and several vendors document Zmodem as an integrated feature.[^12][^13][^14]

### Lineage and Design Goals

Zmodem built directly on the concepts pioneered by Xmodem (and its 1K variant) and Ymodem (which introduced batch transfers), but departed sharply from their monolithic, block-by-block behavior. Its primary goals were:

- Streaming performance over lossy or delayed channels by continuously transmitting data unless interrupted by the receiver.
- Rapid error recovery by resuming from the last confirmed good file offset.
- Data transparency and robust operation over links that are not fully 8-bit clean, through a choice of binary or hex headers.
- Strong integrity protection via CRC (16-bit by default; optional 32-bit) and optional challenge-response to deter hostile or spurious commands.[^1][^2]

### Operational Modes and Capabilities

Zmodem operates in two broad classes of channels:

- 8-bit clean links: Binary headers with ZDLE-encoded subpackets deliver maximum throughput and minimal overhead.
- Constrained links (e.g., those that eat XON/XOFF or are not fully transparent): Hex headers convey supervisory frames in printable hex with a trailing CR/LF and XON, allowing control characters to interrupt or resume flow.

Receiver capability signaling (in ZRINIT) informs the sender about flow control and I/O behavior (e.g., full-duplex capability, overlapped disk I/O, control-character escaping requirements). These signals determine whether the sender uses aggressive streaming with ZCRCQ/ZCRCW or falls back to more conservative, acknowledged segments.[^1][^4]

To situate the protocols historically and operationally, Table 1 summarizes Xmodem, Ymodem, and Zmodem.

To illustrate the progression and trade-offs, Table 1 compares Xmodem, Ymodem, and Zmodem.

| Aspect | Xmodem | Ymodem | Zmodem |
|---|---|---|---|
| Block size | 128 bytes (optional 1K variants) | 1024 bytes in YMODEM-g | Variable-length subpackets (0–1024 bytes) |
| Mode | Stop-and-wait | Stop-and-wait (batch) | Streaming with windowing |
| CRC | Checksum or 16-bit CRC | 16-bit CRC | 16-bit CRC (default), optional 32-bit |
| Batch | No | Yes | Yes |
| Resume | No | No | Yes (ZRPOS) |
| Transparency | Basic | Basic | ZDLE link escaping |
| Hex framing | No | No | Yes (for non–8-bit clean links) |
| Initiation delay | ~10 seconds typical | Similar to Xmodem | Immediate transfer start | 

Table 1. Protocol comparison across Xmodem, Ymodem, and Zmodem (attributes summarized from protocol descriptions and implementer documentation).[^1][^2][^16]

The takeaway is that Zmodem’s streaming and transparency features, together with flexible initiation and resume capabilities, provide robust performance under real-world link conditions that include buffering, flow control, and intermittent errors.



## Frame Architecture and Header Formats

A Zmodem frame begins with a header that specifies the frame type and four bytes of position/flag fields (P0–P3 or F0–F3). The header is followed by zero or more data subpackets. Zmodem uses three header formats: binary with 16-bit CRC, binary with 32-bit CRC, and hex. The receiver supports all three; the sender chooses binary or hex depending on link characteristics and the nature of the transaction.[^1][^2][^4]

Binary headers maximize throughput and are used when the channel is 8-bit clean. Hex headers ensure reliable operation on channels that are not fully transparent to control characters or that transform the eighth bit; they encode bytes as hex digits and append CR/LF and XON to aid debugging and flow control.[^1][^4]

Before detailing the three formats, we define two conventions:

- Position/Flag Fields: The four header bytes after the type are interpreted as either P0–P3 (little-endian file offset, most commonly used in ZRPOS/ZDATA/ZEOF) or F0–F3 (flags). Where a field name is shown in a frame’s description, the meaning is inferred by context and frame type.[^1]
- ZDLE Encoding: To ensure data transparency, Zmodem uses a link escape character (ZDLE, ASCII CAN, 0x18). Special and control bytes, including ZDLE itself, are escaped and transmitted as ZDLE followed by a transformed byte; the receiver reverses the transformation.[^1][^2][^4]

### Binary Header (16-bit CRC)

Binary headers begin with the sequence ZPAD (0x2A, “*”), ZDLE (0x18), and ZBIN (0x41, “A”). The header continues with the frame type byte and four position/flag bytes (F3/P0, F2/P1, F1/P2, F0/P3), followed by a 16-bit CRC. All of these bytes (type and position/flags) are ZDLE-encoded prior to transmission, and the CRC bytes are also ZDLE-encoded.[^1][^2][^4]

This format is used for most data-direction frames when the link is 8-bit clean.

### Binary Header (32-bit CRC)

The 32-bit CRC binary header begins ZPAD, ZDLE, ZBIN32 (0x43, “C”), and then follows the same structure as the 16-bit binary header, except that four CRC bytes (instead of two) follow, all ZDLE-encoded. Support for 32-bit CRC is negotiated through receiver capability flags (CANFC32). Use of 32-bit CRC enhances integrity for both headers and data subpackets.[^2][^4][^7]

Not all implementations support transmitting or receiving 32-bit CRC binary headers. For example, Tera Term’s documentation notes it does not transmit with 32-bit CRC headers.[^4]

### Hex Header

Hex headers are required when the channel is not 8-bit clean or when the receiver needs to issue hex-encoded responses that can be interpreted even under XON/XOFF flow control or line discipline transformations. A hex header begins with ZPAD, ZPAD, ZDLE, ZHEX (0x42, “B”). Each byte of the frame type and the four position/flag bytes is sent as two lowercase hex digits (0–9, a–f), followed by a 16-bit CRC represented as four hex digits. An appended CR/LF and XON (0x11) complete the frame; receivers ignore MSB on receipt.[^1][^4]

### ZDLE and Link Escape Encoding

Data subpackets employ ZDLE encoding to achieve transparency without an explicit byte count. The ZDLE character (ASCII CAN, 0x18) itself is escaped as ZDLE followed by ZDLEE, where ZDLEE is defined as ZDLE ^ 0x40 (i.e., 0x58). Control characters that cannot be reliably transmitted are escaped according to rules that depend on the negotiated capabilities.

Default escaping rules include:

- ZDLE in data: ZDLE, ZDLEE.
- Control characters: transmitter escapes ZDLE, DLE (0x10), XON (0x11), XOFF (0x13), and 0x40 (“@”) when preceded by 0x80 or 0xC0; CR (0x0D) when preceded by 0x80 or 0xC0.
- Additionally, per implementer documentation, characters 0x11, 0x13, 0x10, and 0x90/0x91/0x93 (with MSB set) are subject to flow control ignoring on receive and may be escaped on send.
- When ESCCTL is enabled (agreed via ZSINIT/ZRINIT flags), the transmitter escapes all control characters (bytes with (data & 0x60) == 0) by sending ZDLE and (data ^ 0x40). The receiver reverses this transformation.[^1][^2][^4]

The receiver ignores XON/XOFF and treats ZDLE-prefixed sequences per the rules above to recover the original byte values.

To consolidate the header formats, Table 2 provides a byte-level layout, including start sequences and CRC width.

To make the header structures concrete, Table 2 summarizes the three header formats.

| Element | Binary 16-bit CRC (ZBIN) | Binary 32-bit CRC (ZBIN32) | Hex (ZHEX) |
|---|---|---|---|
| Start | ZPAD (0x2A), ZDLE (0x18), ZBIN (‘A’, 0x41) | ZPAD, ZDLE, ZBIN32 (‘C’, 0x43) | ZPAD, ZPAD, ZDLE, ZHEX (‘B’, 0x42) |
| Type | 1 byte (ZDLE-encoded) | 1 byte (ZDLE-encoded) | 2 hex digits |
| Position/Flags | 4 bytes (ZDLE-encoded): F3/P0, F2/P1, F1/P2, F0/P3 | Same | 8 hex digits: F3/P0…F0/P3 |
| CRC | 2 bytes (ZDLE-encoded) | 4 bytes (ZDLE-encoded) | 4 hex digits (16-bit) |
| Trailer | None | None | CR (0x0D), LF|0x80 (0x8A), XON (0x11) |

Table 2. Header format comparison across ZBIN, ZBIN32, and ZHEX.[^1][^2][^4]

The implementer must ensure that the receiver tolerates hex headers even when binary is preferred, and that hex headers are used for key control exchanges on constrained links. The trailer on hex headers is not protected by the CRC but aids debugging and flow control.



## Frame Types and Payloads

Zmodem defines a rich set of frame types to orchestrate session initiation, capability exchange, file metadata transfer, data streaming, and termination. Table 3 catalogs the principal frames, their directions, header formats, key fields, and payload expectations.

To provide a complete operational map, Table 3 lists the core frames.

| Type | Hex Value | Direction | Typical Header Format | Key Fields (P0–P3 / F0–F3) | Payload / Notes |
|---|---:|---|---|---|---|
| ZRQINIT | 0x00 | Sender → Receiver | Hex | F0–F3 typically 0; may include ZCOMMAND indicator | Requests receiver to send ZRINIT; can signal command mode |
| ZRINIT | 0x01 | Receiver → Sender | Hex | F0–F1: capability flags; ZP0/ZP1: buffer size | Capabilities: CANFDX, CANOVIO, CANBRK, CANCRY, CANLZW, CANFC32, ESCCTL, ESC8 |
| ZSINIT | 0x02 | Sender → Receiver | Binary (ZBIN) | F0–F3: transmitter flags | Attn sequence in ZCRCW data subpacket (max 32 bytes, null-terminated) |
| ZACK | 0x03 | Either → Either | Binary (ZBIN) | P0–P3: file offset (or challenge echo) | Acknowledges ZSINIT, ZCRCQ/ZCRCW, ZCHALLENGE |
| ZFILE | 0x04 | Sender → Receiver | Binary (ZBIN) or Hex | F0–F3: conversion/management/transport options | ZCRCW subpacket with pathname, length, date, mode, etc. |
| ZSKIP | 0x05 | Receiver → Sender | Binary (ZBIN) | P0–P3: usually 0 | Skip current file (batch) |
| ZNAK | 0x06 | Receiver → Sender | Hex | – | Last header garbled |
| ZABORT | 0x07 | Receiver → Sender | Hex | – | Abort batch |
| ZFIN | 0x08 | Sender → Receiver | Binary (ZBIN) | P0–P3: 0 | Session close; peer replies with ZFIN |
| ZRPOS | 0x09 | Receiver → Sender | Hex | P0–P3: resume offset (LE) | Force resend from specified offset |
| ZDATA | 0x0A | Sender → Receiver | Binary (ZBIN) | P0–P3: current file offset (LE) | One or more data subpackets follow |
| ZEOF | 0x0B | Sender → Receiver | Binary (ZBIN) | P0–P3: ending offset (LE) | Confirms EOF reached |
| ZFERR | 0x0C | Either → Either | Binary (ZBIN) | – | File I/O error; aborts protocol transaction |
| ZCRC | 0x0D | Either → Either | Binary (ZBIN) | P0–P1: 16-bit CRC (response) | File CRC request/response |
| ZCHALLENGE | 0x0E | Receiver → Sender | Binary (ZBIN) | P0–P3: random number | Sender echoes in ZACK for security |
| ZCOMPL | 0x0F | Receiver → Sender | Binary (ZBIN) | P0–P3: status | Command completion |
| ZCOMMAND | 0x12 | Sender → Receiver | Binary (ZBIN) | F0: 0 or ZCACK1 | ZCRCW data subpacket with command string |
| ZFREECNT | 0x11 | Sender → Receiver | Binary (ZBIN) | P0–P3: free bytes | Requests ZACK with free space |
| ZSTDERR | 0x13 | Either → Either | Binary (ZBIN) | – | Optional stderr data (rarely implemented) |

Table 3. Frame types and their roles; values and interpretations consolidated from protocol and implementer sources. See text for detailed descriptions.[^1][^2][^4]

The following subsections elaborate on the most critical frames for implementers.

### Session Initiation and Capability Exchange

ZRQINIT allows a sending program to trigger a receiving program to announce itself with ZRINIT, avoiding the legacy Xmodem startup delay. ZRINIT advertises receiver capabilities through flags in F0–F1 and buffer size via ZP0–ZP1. Capabilities include CANFDX (full-duplex), CANOVIO (overlapped disk I/O), CANBRK (break signal), CANCRY (decryption), CANLZW (uncompress), CANFC32 (32-bit frame check), and escape requirements (ESCCTL, ESC8).[^1][^2]

ZSINIT conveys transmitter-side settings and transmits the receiver’s “Attention” string (Attn) in a ZCRCW subpacket. Attn tells the sender how the receiver will interrupt it on error—e.g., by sending a break or a control sequence—and can configure ESCCTL to request that all control characters be escaped.[^1][^2]

ZACK acknowledges ZSINIT (and other actions). When responding to ZCHALLENGE, ZACK echoes the same 32-bit value for security verification.[^1][^2]

### File Metadata (ZFILE) and Options

ZFILE introduces a file and its attributes. The payload, delivered in a ZCRCW data subpacket, contains:

- Pathname (null-terminated; required for batch).
- Length (optional decimal string of data bytes).
- Modification date (optional; octal seconds since 1970-01-01 00:00:00 UTC).
- File mode (optional octal; 0 if not Unix; 0x8000 bit indicates regular file).
- Optional serial number, files remaining, bytes remaining, and file type.
- Termination: a null byte; if only pathname is sent, an extra null terminates the record.[^1][^2]

Options bits, carried in F0–F3, govern conversion, management, and transport:

- ZF0 (Conversion): ZCBIN (binary; inhibit conversion), ZCNL (convert end-of-line), ZCRECOV (resume interrupted transfer).
- ZF1 (Management): e.g., ZMNEWL, ZMCRC, ZMAPND, ZMCLOB, ZMDIFF, ZMPROT, ZMNEW (various overwrite/append/compare policies).
- ZF2 (Transport): ZTLZW (Lempel-Ziv compression compatible with compress 4.0), ZTCRYPT (encryption; key provided), ZTRLE (run-length encoding).
- ZF3 (Extended): ZTSPARS (sparse/segmented handling).[^1][^2]

Receiver options generally override sender options, with ZCBIN taking precedence over conversion options.[^1]

### Data Transfer (ZDATA, ZEOF)

ZDATA announces the file offset in P0–P3 (little-endian) and is followed by one or more data subpackets. Subpacket termination and flow-control semantics are determined by the frameend character:

- ZCRCE: Last subpacket in the frame; no response expected.
- ZCRCG: Non-stop; do not wait for response unless an error is detected.
- ZCRCQ: Query; sender waits for ZACK (with offset) before continuing.
- ZCRCW: Wait; sender expects a response (ZACK or other) before sending the next frame.[^1][^2]

ZEOF reports the final offset and should match the receiver’s file cursor; mismatches trigger ZRPOS to force resend from the last confirmed good offset. ZFERR signals unrecoverable file I/O errors.[^1]

### Session Termination (ZFIN, ZABORT)

The sender terminates a session by sending ZFIN; the receiver responds in kind. The sender then transmits “OO” (Over and Out) and exits; the receiver waits briefly for “O” characters before exiting. ZABORT is used by the receiver to terminate a batch; the sender then initiates the ZFIN sequence.[^1][^2]



## Byte-Level Specifications and CRC

This section consolidates the precise byte sequences for the three header formats and describes ZDLE escaping and CRC computation in detail.

To illustrate the binary 16-bit header, Table 4 shows the byte-level layout from the leading ZPAD through the CRC.

To make binary headers implementable without ambiguity, Table 4 details the exact sequence.

| Offset | Field | Typical Value(s) | Notes |
|---:|---|---|---|
| 0 | ZPAD | 0x2A | “*” |
| 1 | ZDLE | 0x18 | CAN |
| 2 | ZBIN indicator | 0x41 (“A”) | 16-bit CRC binary header |
| 3 | Frame type | 0x00–0x13 | ZDLE-encoded |
| 4 | F3/P0 | – | ZDLE-encoded |
| 5 | F2/P1 | – | ZDLE-encoded |
| 6 | F1/P2 | – | ZDLE-encoded |
| 7 | F0/P3 | – | ZDLE-encoded |
| 8 | CRC-1 | – | ZDLE-encoded; high byte |
| 9 | CRC-2 | – | ZDLE-encoded; low byte |

Table 4. Binary header (16-bit CRC) layout. All bytes from type through CRC are ZDLE-encoded; see text for CRC computation and encoding rules.[^1][^2][^4]

The binary 32-bit header adds two more CRC bytes after the position/flags (offsets 10–11) and uses ZBIN32 (0x43, “C”) at offset 2.[^2][^4]

The hex header uses printable encoding and a trailer:

- Offsets 0–3: ZPAD, ZPAD, ZDLE, ZHEX (0x42, “B”).
- Offsets 4–17: type and F3/P0…F0/P3 as eight hex digits.
- Offsets 18–21: CRC as four hex digits.
- Trailer: CR (0x0D), LF|0x80 (0x8A), XON (0x11).[^1][^4]

### ZDLE Escaping Rules (Send/Receive)

To guarantee transparency:

- Escape ZDLE as ZDLE, ZDLEE (0x18, 0x58).
- Escape control characters per the current negotiated behavior:
  - Always escape ZDLE, DLE (0x10), XON (0x11), XOFF (0x13).
  - Escape CR (0x0D) and “@” (0x40) when they appear with the high bit set (i.e., 0x8D and 0xC0).
- If ESCCTL is enabled, escape all control characters ((data & 0x60) == 0) by sending ZDLE and (data ^ 0x40); the receiver restores the original by XORing back with 0x40.
- Receivers ignore XON/XOFF in-band to avoid spurious pauses; they should not treat XON as a command unless it is part of a hex header trailer.[^1][^2][^4]

### CRC Computation and Polynomial

Zmodem employs CRC for both headers and data subpackets. By default, it uses a 16-bit CRC aligned with the XMODEM variant (MSB-first, polynomial 0x1021, initial value 0x0000, no reflection, XOR out 0x0000). This CRC covers the frame type and the four position/flag bytes for headers; for data subpackets, it covers the data bytes and the frameend character. The CRC bytes are transmitted ZDLE-encoded.[^1][^7][^8]

When both ends advertise capability, a 32-bit CRC may be used to strengthen integrity for both headers and data. The 32-bit CRC option is signaled by CANFC32 in ZRINIT/ZSINIT; its polynomial is not specified in the cited sources with a canonical constant here, but implementers should follow the referenced standards.[^2][^7]

Table 5 summarizes the CRC variants used by Zmodem.

| CRC | Width | Polynomial | Init | RefIn | RefOut | XORout | Usage in Zmodem |
|---|---:|---:|---:|---:|---:|---:|---|
| CRC-16/XMODEM | 16 | 0x1021 | 0x0000 | No | No | 0x0000 | Default for headers and data |
| CRC-32 | 32 | – | – | – | – | – | Optional, when CANFC32 is set; specifics per standards |

Table 5. CRC parameters and usage in Zmodem. The 16-bit polynomial and parameters correspond to the MSB-first V.41 form; the 32-bit CRC uses the negotiated standards, with CANFC32 signaling support.[^1][^2][^7][^8]

Implementation note: Because Zmodem transmits CRC high byte first, implementers must ensure consistent big-endian ordering of the CRC word on the wire for the 16-bit case.[^7]



## Endianness and Data Format

File positions and lengths (e.g., in ZRPOS, ZDATA, ZEOF) are encoded little-endian across P0–P3, with P0 as the least significant byte. Most numeric multi-byte fields in headers (including offsets) follow this convention, while the CRC itself is transmitted high byte first for the 16-bit case.[^1][^4]

ZFILE metadata is transmitted as ASCII:

- Length: decimal string.
- Modification date: octal string of seconds since 1970-01-01 00:00:00 UTC; zero means unknown.
- Mode: octal string; 0 if not Unix; the 0x8000 bit indicates a regular file on Unix systems.
- Serial number, files remaining, bytes remaining: optional decimal/octal fields, depending on the item, terminated by a single null byte.[^1][^2]

Conversion options (ZF0 bits) govern end-of-line handling and binary/text behavior:

- ZCBIN requests binary transfer (no conversion).
- ZCNL requests conversion of received end-of-line to local convention.
- ZCRECOV supports resuming an interrupted transfer (not for converted files or some single-ended transport options).[^1][^2]

Table 6 maps the ZFILE metadata fields and their encodings.

To clarify metadata parsing, Table 6 outlines the ZFILE payload fields.

| Field | Encoding | Required | Notes |
|---|---|---|---|
| Pathname | ASCII, null-terminated | Yes | No embedded spaces; slash “/” separators |
| Length | Decimal string | No | Display/use as estimate |
| Modification date | Octal seconds since Unix epoch | No | 0 implies unknown |
| Mode | Octal | No | 0x8000 bit indicates regular file on Unix |
| Serial number | Octal string | No | Optional |
| Files remaining | Decimal | No | Optional |
| Bytes remaining | Decimal | No | Optional |
| File type | Decimal | No | Optional (e.g., sequential vs other) |
| Terminator | NUL (0x00) | – | If only pathname, two NULs close the record |

Table 6. ZFILE payload fields and encodings; per protocol and implementer descriptions.[^1][^2]

End-to-end, the sender should prefer ZCBIN for binary files and avoid conversions that may corrupt data. The receiver’s options override sender options where conflicts arise; ZCBIN inhibits conversion unconditionally.[^1]



## Session Flow and State Machine

Zmodem’s session can be understood as a state machine with transitions triggered by frames and errors. The sender and receiver maintain state, including the current file offset, capabilities, and windowing strategy.

### Initiation

The sender typically issues an invocation to the receiver (e.g., “rz\r”), then sends ZRQINIT. The receiver responds with ZRINIT (or ZCHALLENGE if security verification is enabled). If a challenge is received, the sender replies with ZACK echoing the random number. The sender then sends ZSINIT (optional), conveying Attn and escape requirements, and awaits ZACK. Once capabilities are established, the sender transmits ZFILE with options and a ZCRCW data subpacket containing the file metadata.[^1][^2]

### Data Transfer and Resume

The receiver decides whether to skip, request a CRC compare, or start/continue transfer. To begin or resume, it sends ZRPOS with the desired offset (little-endian P0–P3). The sender replies with ZDATA bearing the same offset and transmits subpackets:

- ZCRCG for non-stop streaming with minimal turnarounds.
- ZCRCQ to request ZACK acknowledgments, supporting sliding-window behavior.
- ZCRCW to pause and wait for a response before continuing.

On error (e.g., CRC mismatch or offset misalignment), the receiver sends Attn and ZRPOS specifying the last good offset. The sender purges output buffers, resets its cursor to the requested offset, and resumes. ZEOF confirms end-of-file; the receiver compares offsets and responds with ZRINIT for the next file or ZRPOS if resend is needed.[^1]

### Termination

After the last file, the sender issues ZFIN; the receiver replies with ZFIN. The sender then sends “OO” and exits. The receiver waits briefly for “O” characters and then exits.[^1][^2]

Table 7 summarizes the state transitions and actions.

To connect sender and receiver perspectives, Table 7 outlines the primary states.

| State | Sender Action | Receiver Action | Event/Trigger |
|---|---|---|---|
| Init | Send ZRQINIT; optionally “rz\r” | Send ZRINIT or ZCHALLENGE | Capability exchange |
| Capabilities | Send ZSINIT (Attn, ESCCTL) | Respond ZACK | Align escape and flow-control rules |
| File Offer | Send ZFILE + ZCRCW metadata | Decide skip/CRC/reread | ZF0–ZF3 options interpreted |
| Data Start | Send ZDATA + subpackets | Send ZRPOS to start/resume | Offset agreement |
| Streaming | Send ZCRCG/ZCRCQ/ZCRCW | Send ZACK or ZRPOS as needed | Windowing and error control |
| EOF | Send ZEOF | Compare offsets; accept/ABORT | Close file; next file or FIN |
| Finish | Send ZFIN; “OO” | Reply ZFIN; wait for “O” | Session close |

Table 7. Session state machine overview (high-level view). Actual implementations may interleave command frames and batch handling.[^1][^2]



## SSH Integration Considerations

Zmodem is frequently used inside interactive SSH sessions using tools such as zssh. In this model, the SSH connection is multiplexed between a remote shell and a Zmodem transfer mode by switching the remote PTY between a normal shell and a program that runs rz/sz. This allows file transfers without re-authentication or opening a separate connection.[^5]

Key considerations:

- 8-bit cleanliness: Both the local and remote PTY/TTY must be 8-bit clean for binary transfers to complete reliably. Implementers report failures when line disciplines or terminal drivers strip or transform the eighth bit; using rz with appropriate escape options (e.g., -e) can mitigate issues in some environments.[^5]
- Binary integrity: SSH channels transport binary data faithfully; however, mid-session switching and terminal state changes can leave the terminal “upset” after a failed or interrupted transfer. Users may need to reset the terminal or press return a few times to regain a stable prompt.[^5]
- Filter/firewall impacts: Inline filtering or sanitization that meddles with control characters (e.g., XON/XOFF, CAN) can break Zmodem’s link escaping and flow-control semantics. Since Zmodem relies on precise escape sequences and transparent carriage of control bytes, any in-line “optimization” is likely to degrade reliability.
- Alternative tools: Many modern terminal clients and servers implement Zmodem over SSH natively, enabling drag-and-drop or menu-driven transfers without a separate wrapper. Where PTY constraints prevent Zmodem, tools like scp/sftp are recommended.[^12][^13][^14]

Table 8 summarizes integration modes and pitfalls.

To help operators choose an approach, Table 8 outlines common integration patterns.

| Mode | Pros | Cons / Pitfalls |
|---|---|---|
| zssh (PTY switch) | No re-auth; interactive; leverages existing SSH | Requires 8-bit clean PTY on both ends; terminal state disruptions on abort; careful escape handling needed |
| Terminal client with built-in Zmodem | User-friendly; no wrapper; integrated UX | Client-specific limitations; still requires 8-bit clean path and PTY |
| scp/sftp | Standard, secure, widely supported | New connection or authentication may be required; not “inline” to an existing shell session |

Table 8. SSH integration patterns and common challenges.[^5][^12][^13][^14]



## Error Handling and Recovery

Zmodem’s error model is tied to the CRC on headers and data, with rapid resume mechanisms to minimize retransmissions. When a header is corrupted, the receiver may respond with ZNAK, but more commonly sends ZRPOS to specify the last good offset. The receiver’s Attn mechanism triggers an immediate sender interrupt when errors are detected; the sender must then sample or receive an error packet and act accordingly.[^1]

Timeouts are necessary in several places:

- When sending ZCRCW and waiting for a response (e.g., after ZSINIT or ZFILE), the sender should use a timeout and retry or abort with ZFIN/ZABORT as appropriate.
- When a reverse interrupt is expected but not received within a bounded time (e.g., after spurious XOFF), the receiver should timeout and send an interrupt sequence to restore flow.
- When a long noise burst corrupts multiple frames and the sender remains silent, the receiver’s timeout triggers re-initialization or termination logic.

Resume is the cornerstone of Zmodem recovery. ZRPOS conveys the resumption offset; upon receipt, the sender resets its file cursor and resumes streaming. ZEOF is only accepted when its offset matches the receiver’s final cursor; otherwise, a ZRPOS is sent to close the gap. ZFERR is treated as a protocol-level abort condition for the current transaction.[^1][^2]

Table 9 maps common error conditions to protocol responses.

To aid robust implementation, Table 9 lists typical recovery actions.

| Error Condition | Detection | Receiver Action | Sender Action |
|---|---|---|---|
| Header CRC mismatch | Header CRC fail | Send ZNAK or ZRPOS | Reset to last good offset upon ZRPOS |
| Data CRC mismatch | Data CRC fail | Send Attn; send ZRPOS | Purge output; resume at ZRPOS offset |
| Spurious XOFF or flow stall | Timeout; no reverse traffic | Timeout; send Attn sequence with XON | Resume sending upon receiving hex header |
| ZCRCW waiting for response | Timeout waiting for ZACK/ZRPOS | Retry decision or abort | Retry ZCRCW or abort session |
| File offset mismatch at EOF | ZEOF offset ≠ receiver offset | Send ZRPOS with last good offset | Resend from specified offset |
| File I/O error | OS error on read/write | Send ZFERR; abort file/batch | Abort or move to next file per policy |

Table 9. Error conditions and Zmodem-native recovery strategies.[^1][^2]



## Security Considerations

Zmodem includes a simple challenge-response mechanism to mitigate accidental or malicious acceptance of unauthorized commands. The receiver may send ZCHALLENGE containing a random 32-bit number; the sender replies with ZACK echoing that number, proving liveness and intent. While this thwarts certain trivial Trojan-horse patterns, it does not constitute strong authentication.[^1][^2]

When command execution features (ZCOMMAND) are exposed, operators should ensure:

- Explicit user consent and clear indicators when a remote side proposes to run commands.
- A trusted channel for capability exchange and challenge-response, preferably within an authenticated SSH session where terminal logging provides an audit trail.[^1][^2]



## Implementation Notes and Debugging

Robust Zmodem implementations share several common practices:

- Escaping discipline: Strictly follow ZDLE encoding rules, including ZDLEE for the escape character itself. On links with nontransparent flow control, ensure hex headers are used for supervisory frames and that the receiver ignores XON/XOFF except as part of a hex trailer.
- CRC accuracy: Implement CRC-16/XMODEM correctly (MSB-first, polynomial 0x1021, init 0x0000, no reflection, XORout 0x0000) and ensure CRC bytes are ZDLE-encoded. When CANFC32 is negotiated, align on a 32-bit CRC variant and compute it consistently for both headers and data.[^1][^2][^7][^8]
- Windowing strategies: Use ZCRCG for aggressive streaming, ZCRCQ to request periodic ZACKs (sliding window), and ZCRCW where the receiver needs to intersperse responses (e.g., overlapped I/O constraints). Choose subpacket sizes appropriate to the link (e.g., 256 bytes under ~2400 bps, 1024 bytes above ~4800 bps) to balance overhead and error recovery.[^2]
- Hex header trailer behavior: Receivers should ignore MSB on hex encodings and treat the CR/LF/XON trailer as framing guidance rather than protected data.[^4]
- PTY and SSH caveats: Ensure 8-bit clean operation across local and remote PTYs; if the path is not clean, expect failures or require explicit escape handling (e.g., rz -e). After aborted transfers, terminal state may require a reset.[^5]



## Appendices

### Appendix A: Complete Frame Type Reference

Table A1 consolidates frame types, hex values, directions, typical header formats, and payload semantics for implementer reference.

To serve as a compact aide-memoire, Table A1 summarizes the frames.

| Type | Value | Direction | Header | Payload/Notes |
|---|---:|---|---|---|
| ZRQINIT | 0x00 | S→R | Hex | Invite ZRINIT; may indicate ZCOMMAND |
| ZRINIT | 0x01 | R→S | Hex | Flags (CANFDX, CANOVIO, …), buffer size |
| ZSINIT | 0x02 | S→R | Binary | Attn in ZCRCW; ESCCTL/TESC8 |
| ZACK | 0x03 | Either | Binary | Offset or challenge echo |
| ZFILE | 0x04 | S→R | Binary/Hex | Metadata in ZCRCW; options in F0–F3 |
| ZSKIP | 0x05 | R→S | Binary | Skip file |
| ZNAK | 0x06 | R→S | Hex | Header garbled |
| ZABORT | 0x07 | R→S | Hex | Abort batch |
| ZFIN | 0x08 | S→R | Binary | Session close |
| ZRPOS | 0x09 | R→S | Hex | Resume offset (LE) |
| ZDATA | 0x0A | S→R | Binary | Offset + subpackets |
| ZEOF | 0x0B | S→R | Binary | Ending offset (LE) |
| ZFERR | 0x0C | Either | Binary | File I/O error |
| ZCRC | 0x0D | Either | Binary | File CRC request/response |
| ZCHALLENGE | 0x0E | R→S | Binary | Random number |
| ZCOMPL | 0x0F | R→S | Binary | Completion status |
| ZFREECNT | 0x11 | S→R | Binary | Free space query |
| ZCOMMAND | 0x12 | S→R | Binary | Command in ZCRCW; ZCACK1 option |
| ZSTDERR | 0x13 | Either | Binary | Optional stderr data |

Table A1. Frame type reference (values and semantics per protocol and implementer documentation).[^1][^2][^4]

### Appendix B: CRC Computation Parameters

Table B1 reiterates the CRC parameters relevant to Zmodem.

To support correct implementations, Table B1 lists the CRC parameters.

| CRC | Width | Polynomial | Init | RefIn | RefOut | XORout | Notes |
|---|---:|---:|---:|---:|---:|---:|---|
| CRC-16/XMODEM | 16 | 0x1021 | 0x0000 | No | No | 0x0000 | Used for headers/data by default |
| CRC-32 | 32 | – | – | – | – | – | Optional when CANFC32 set |

Table B1. CRC parameters. The 16-bit values reflect the MSB-first form (V.41); 32-bit specifics follow the negotiated standard.[^1][^2][^7][^8]

### Appendix C: Glossary

- ZPAD: Padding character (0x2A, “*”) that starts a header.
- ZDLE: Zmodem Data Link Escape character (ASCII CAN, 0x18).
- ZBIN / ZBIN32 / ZHEX: Binary 16-bit CRC header, binary 32-bit CRC header, and hex header indicators.
- ZCRCQ / ZCRCW / ZCRCG / ZCRCE: Data subpacket frameend semantics (Query, Wait, Go, End).
- CANFDX / CANOVIO / CANBRK / CANCRY / CANLZW / CANFC32 / ESCCTL / ESC8: Capability flags advertised by the receiver/transmitter.
- ZRPOS: Resume transfer at specified file offset.
- ZFILE: File introduction frame, including metadata and options.

### Appendix D: Quick Reference — ZDLE Escaping

Table D1 provides a quick matrix of when to escape and how to decode.

For rapid implementation, Table D1 condenses the escape rules.

| Byte (orig) | Send Encoding | Receive Decoding | Condition |
|---|---|---|---|
| 0x18 (ZDLE) | 0x18, 0x58 (ZDLEE) | 0x18 | Always |
| 0x10 (DLE) | ZDLE + (0x10 ^ 0x40) | XOR 0x40 | Default escape |
| 0x11 (XON) | ZDLE + (0x11 ^ 0x40) | XOR 0x40 | Default escape; receiver ignores XON in-stream |
| 0x13 (XOFF) | ZDLE + (0x13 ^ 0x40) | XOR 0x40 | Default escape; receiver ignores XOFF in-stream |
| 0x0D (CR) | ZDLE + (0x0D ^ 0x40) | XOR 0x40 | When high-bit set (0x8D) or per negotiation |
| 0x40 (“@”) | ZDLE + (0x40 ^ 0x40) | XOR 0x40 | When high-bit set (0xC0) |
| Any control ((data & 0x60) == 0) | ZDLE + (data ^ 0x40) | XOR 0x40 | If ESCCTL enabled |

Table D1. ZDLE escape and decode rules; always apply ZDLE → ZDLEE for the escape itself.[^1][^2][^4]



## References

[^1]: ZMODEM Protocol Description (Chuck Forsberg, 1986). https://www.tuhs.org/Usenet/comp.sources.unix/1986-May/004372.html
[^2]: ZMODEM Protocol Overview and Specification (b0b.com). https://b0b.com/ZMODEM.TXT
[^3]: ZMODEM - Wikipedia. https://en.wikipedia.org/wiki/ZMODEM
[^4]: ZMODEM Protocol (Tera Term Project Wiki). https://github.com/TeraTermProject/teraterm/wiki/ZMODEM-Protocol
[^5]: zssh(1) — Zmodem SSH (manual page). https://man.archlinux.org/man/zssh.1.en
[^6]: CRC-16/IBM-3740 and CRC-16/XMODEM Catalogue. https://reveng.sourceforge.io/crc-catalogue/16.htm
[^7]: ITU-T Recommendation V.41. https://www.itu.int/rec/T-REC-V.41/en
[^8]: Kermit Protocol Manual (Archived). https://web.archive.org/web/20230121021518/http://www.columbia.edu/kermit/ftp/e/kproto.doc
[^9]: sz(1) — Linux man page. https://linux.die.net/man/1/sz
[^10]: rz, rb, rz — Ubuntu manpages. https://manpages.ubuntu.com/manpages/jammy/man1/rz.1.html
[^11]: Remote-Serial-Console-HOWTO: Xmodem, Ymodem and Zmodem. https://tldp.org/HOWTO/Remote-Serial-Console-HOWTO/upload-zmodem.html
[^12]: ZOC: Zmodem File Transfer (SSH/Telnet client help). https://www.emtec.com/zoc/help/en/10381/zmodem-file-transfer
[^13]: Extra! User Guide: Zmodem File Transfer. https://www.microfocus.com/documentation/extra/9-6/user-guide/zmodem-ch.htm?view=print
[^14]: Using Zmodem with Anzio. https://www.anzio.com/resources/using-zmodem-anzio
[^15]: YMODEM - Wikipedia. https://en.wikipedia.org/wiki/YMODEM
[^16]: XMODEM/YMODEM Protocol Reference (Zubax Wiki). https://wiki.zubax.com/en/public/development/XMODEMYMODEM-protocol-reference