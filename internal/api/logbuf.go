package api

import (
	"bytes"
	"sync"

	log "github.com/sirupsen/logrus"
)

const maxLogBytes = 4 * 1024 * 1024 // 4 MB

// LogBuffer is a thread-safe growing byte buffer that captures logrus entries.
type LogBuffer struct {
	mu  sync.RWMutex
	buf bytes.Buffer
}

var globalLogBuf = &LogBuffer{}

// Levels implements logrus.Hook.
func (h *LogBuffer) Levels() []log.Level {
	return log.AllLevels
}

// Fire implements logrus.Hook.
func (h *LogBuffer) Fire(entry *log.Entry) error {
	line, err := entry.String()
	if err != nil {
		return nil
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	// Reset buffer when it exceeds the max size.
	if h.buf.Len()+len(line) > maxLogBytes {
		h.buf.Reset()
	}
	h.buf.WriteString(line)
	return nil
}

// Read returns a copy of log bytes starting from byte offset skip.
func (h *LogBuffer) Read(skip int) []byte {
	h.mu.RLock()
	defer h.mu.RUnlock()
	data := h.buf.Bytes()
	if skip >= len(data) {
		return nil
	}
	result := make([]byte, len(data)-skip)
	copy(result, data[skip:])
	return result
}

// RegisterLogHook attaches the global log buffer to the logrus default logger.
func RegisterLogHook() {
	log.AddHook(globalLogBuf)
}
