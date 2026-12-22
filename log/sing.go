package log

import (
	"context"
	"fmt"

	L "github.com/metacubex/sing/common/logger"
)

type singLogger struct{}

// singLog formats the arguments only for an event somebody will see.
func singLog(level LogLevel, args []any) {
	if Enabled(level) {
		emit(level, "%s", fmt.Sprint(args...))
	}
}

func (l singLogger) TraceContext(ctx context.Context, args ...any) {
	singLog(DEBUG, args)
}

func (l singLogger) DebugContext(ctx context.Context, args ...any) {
	singLog(DEBUG, args)
}

func (l singLogger) InfoContext(ctx context.Context, args ...any) {
	singLog(INFO, args)
}

func (l singLogger) WarnContext(ctx context.Context, args ...any) {
	singLog(WARNING, args)
}

func (l singLogger) ErrorContext(ctx context.Context, args ...any) {
	singLog(ERROR, args)
}

func (l singLogger) FatalContext(ctx context.Context, args ...any) {
	Fatalln("%s", fmt.Sprint(args...))
}

func (l singLogger) PanicContext(ctx context.Context, args ...any) {
	Fatalln("%s", fmt.Sprint(args...))
}

func (l singLogger) Trace(args ...any) {
	singLog(DEBUG, args)
}

func (l singLogger) Debug(args ...any) {
	singLog(DEBUG, args)
}

func (l singLogger) Info(args ...any) {
	singLog(INFO, args)
}

func (l singLogger) Warn(args ...any) {
	singLog(WARNING, args)
}

func (l singLogger) Error(args ...any) {
	singLog(ERROR, args)
}

func (l singLogger) Fatal(args ...any) {
	Fatalln("%s", fmt.Sprint(args...))
}

func (l singLogger) Panic(args ...any) {
	Fatalln("%s", fmt.Sprint(args...))
}

type singInfoToDebugLogger struct {
	singLogger
}

func (l singInfoToDebugLogger) InfoContext(ctx context.Context, args ...any) {
	singLog(DEBUG, args)
}

func (l singInfoToDebugLogger) Info(args ...any) {
	singLog(DEBUG, args)
}

var (
	SingLogger            L.ContextLogger = singLogger{}
	SingInfoToDebugLogger L.ContextLogger = singInfoToDebugLogger{}
)
