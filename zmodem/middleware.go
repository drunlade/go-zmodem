package zmodem

import (
	"context"
	"io"
	"log"
	"os"
	"time"
)

type ZModem struct {
	funcOnSendRequest     SendFunc
	funcOnReceiveRequest  ReceiveFunc
	funcOnProgress        OnProgressFunc
	funcOnSendComplete    SendCompleteFunc
	funcOnReceiveComplete ReceiveCompleteFunc
	context               *context.Context
	transferActive        bool // Set to true when a transfer is active, which prevents any terminal-related traffic interfering, such as key-presses, mouse reporting, keep-alive, etc
	log                   *log.Logger
	config                *Config
}

func (z *ZModem) SetLogger(l *log.Logger) {
	z.log = l
}

var DefaultConfig = &Config{
	SendTimeout:               10000,
	ReceiveTimeout:            10000,
	MaxRetries:                3,
	PacketSize:                1024,
	WindowSize:                1024,
	UseCRC32:                  true,
	ReliableFallback:          true,
	ReliableFallbackThreshold: 3,
	ProgressInterval:          300,
}

type LogLevel int

const (
	LogLevelNone  LogLevel = 0 // No logging
	LogLevelFuncs LogLevel = 1 // Include function calls like "SendRequest" and "ReceiveRequest" etc.
	LogLevelProto LogLevel = 2 // Include protocol traffic, so "ZRINIT" etc
	LogLevelData  LogLevel = 3 // Include protocol traffic and actual data, though file data should be truncated to the first 64 bytes
)

type Config struct {
	SendTimeout               int // In milliseconds
	ReceiveTimeout            int // In milliseconds
	MaxRetries                int
	PacketSize                int // In bytes
	WindowSize                int // In bytes
	UseCRC32                  bool
	ReliableFallback          bool // If the remote requests retransmission for the same data more than X time, fallback to much smaller packets for that block of data
	ReliableFallbackThreshold int  // How many times the remote requests retransmission for the same data before falling back to much smaller packets
	ProgressInterval          int  // In milliseconds, how often to report progress using funcOnProgress
	DebugLevel                LogLevel
}

type File struct {
	Name     string
	Path     string
	Handle   os.File
	Size     int32
	Mode     int
	ModTime  time.Time
	Progress int // 0-100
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

func NewZModem(sshInput *io.Reader, sshOutput *io.Writer, wrappedInput *io.Writer, wrapperOutput *io.Reader, config *Config) *ZModem {
	return &ZModem{}
}

// Start the ZModem filter, this is expected to run in a Go routine
func (z *ZModem) Start(c *context.Context) error {
	return nil
}

// Close the ZModem filter
func (z *ZModem) Close() error {
	return nil
}

func (z *ZModem) SetOnSendRequest(f SendFunc) error {
	return nil
}

func (z *ZModem) SetOnReceiveRequest(f ReceiveFunc) error {
	return nil
}

func (z *ZModem) SetOnProgress(f func(progress int)) error {
	return nil
}

func (z *ZModem) SetOnSendComplete(f SendCompleteFunc) error {
	return nil
}

func (z *ZModem) SetOnReceiveComplete(f ReceiveCompleteFunc) error {
	return nil
}
