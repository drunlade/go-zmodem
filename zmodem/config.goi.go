package zmodem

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
