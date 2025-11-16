package zmodem

// Protocol constants etc. go in here, such as ZRQINIT, ZRINIT, ZSINIT etc

type LogLevel int

const (
	LogLevelNone  LogLevel = 0 // No logging
	LogLevelFuncs LogLevel = 1 // Include function calls like "SendRequest" and "ReceiveRequest" etc.
	LogLevelProto LogLevel = 2 // Include protocol traffic, so "ZRINIT" etc
	LogLevelData  LogLevel = 3 // Include protocol traffic and actual data, though file data should be truncated to the first 64 bytes
)
