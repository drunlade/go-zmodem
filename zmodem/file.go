package zmodem

import (
	"os"
	"time"
)

type File struct {
    Name     string
    Path     string
    Handle   *os.File
    Size     int32
    Mode     int
    ModTime  time.Time
    Progress int // 0-100
}
