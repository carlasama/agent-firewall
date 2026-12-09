// Package telemetry sets up structured logging (and, from phase 2, metrics).
package telemetry

import (
	"fmt"
	"io"
	"log/slog"
)

// NewLogger builds a slog logger. In stdio mode w must be stderr: stdout
// carries the MCP stream, and a stray log line there corrupts it.
func NewLogger(w io.Writer, level, format string) (*slog.Logger, error) {
	var lv slog.Level
	if err := lv.UnmarshalText([]byte(level)); err != nil {
		return nil, fmt.Errorf("log level: %w", err)
	}
	opts := &slog.HandlerOptions{Level: lv}
	switch format {
	case "json":
		return slog.New(slog.NewJSONHandler(w, opts)), nil
	case "text":
		return slog.New(slog.NewTextHandler(w, opts)), nil
	default:
		return nil, fmt.Errorf("log format %q: want json or text", format)
	}
}
