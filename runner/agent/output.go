package agent

import (
	"bytes"
	"context"
	"log/slog"
	"slices"
	"sync"
	"time"

	"github.com/andrebq/taskman/runner"
)

const (
	batchLines      = 10
	batchInterval   = time.Second
	maxPendingLines = 1000
	maxLineSize     = 16 << 10

	firstRetryDelay = time.Second
	maxRetryDelay   = 10 * time.Second
)

type uploader interface {
	UploadOutput(ctx context.Context, out *runner.TaskOutput) error
}

type stream struct {
	pending []runner.Line
	next    int
}

func (s *stream) add(content string) {
	s.pending = append(s.pending, runner.Line{Idx: s.next, Content: content})
	s.next++
	if over := len(s.pending) - maxPendingLines; over > 0 {
		slog.Warn("output from agent lost due to output queue size", "overLimit", over)
		s.pending = slices.Delete(s.pending, 0, over)
	}
}

// remove removes the lines that were sent. It compares Idx, because add
// can drop lines from the start of pending during the upload.
func (s *stream) remove(sent []runner.Line) {
	if len(sent) == 0 {
		return
	}
	last := sent[len(sent)-1].Idx
	i := 0
	for i < len(s.pending) && s.pending[i].Idx <= last {
		i++
	}
	s.pending = slices.Delete(s.pending, 0, i)
}

// batcher collects the output lines of one task and sends them in batches.
type batcher struct {
	taskID string
	up     uploader
	log    *slog.Logger

	mu             sync.Mutex
	stdout, stderr stream

	full chan struct{}
}

func newBatcher(taskID string, up uploader, log *slog.Logger) *batcher {
	return &batcher{taskID: taskID, up: up, log: log, full: make(chan struct{}, 1)}
}

func (b *batcher) addStdout(content string) { b.add(&b.stdout, content) }
func (b *batcher) addStderr(content string) { b.add(&b.stderr, content) }

func (b *batcher) add(s *stream, content string) {
	b.mu.Lock()
	s.add(content)
	n := len(b.stdout.pending) + len(b.stderr.pending)
	b.mu.Unlock()
	if n >= batchLines {
		select {
		case b.full <- struct{}{}:
		default:
		}
	}
}

// run sends a batch when batchLines lines wait, or every batchInterval. It
// returns when stop is closed or ctx is done.
func (b *batcher) run(ctx context.Context, stop <-chan struct{}) {
	t := time.NewTicker(batchInterval)
	defer t.Stop()
	for {
		select {
		case <-stop:
			return
		case <-ctx.Done():
			return
		case <-t.C:
			b.flush(ctx, nil)
		case <-b.full:
			b.flush(ctx, nil)
			t.Reset(batchInterval)
		}
	}
}

func (b *batcher) snapshot() *runner.TaskOutput {
	b.mu.Lock()
	defer b.mu.Unlock()
	return &runner.TaskOutput{
		TaskID: b.taskID,
		Stdout: slices.Clone(b.stdout.pending),
		Stderr: slices.Clone(b.stderr.pending),
	}
}

// taskStatus is the result of a task that stopped.
type taskStatus struct {
	exitCode int
	err      string
}

// flush sends the pending lines. A nil status sends only lines. A status
// that is not nil also marks the task as done. If the upload fails with an
// error that a retry can fix, the lines stay pending for the next flush.
// It returns true if the batch is done (sent or dropped).
func (b *batcher) flush(ctx context.Context, status *taskStatus) bool {
	out := b.snapshot()
	if status == nil && len(out.Stdout) == 0 && len(out.Stderr) == 0 {
		return true
	}
	if status != nil {
		out.Done = true
		out.ExitCode = status.exitCode
		out.Error = status.err
	}
	err := b.up.UploadOutput(ctx, out)
	if err != nil && !permanent(err) {
		b.log.WarnContext(ctx, "agent: output upload failed, will retry", "task", b.taskID, "error", err)
		return false
	}
	if err != nil {
		b.log.ErrorContext(ctx, "agent: server rejected output, dropping batch", "task", b.taskID, "error", err)
	}
	b.mu.Lock()
	b.stdout.remove(out.Stdout)
	b.stderr.remove(out.Stderr)
	b.mu.Unlock()
	return true
}

// finish sends the last lines with Done set. It retries until the upload
// succeeds, the server rejects it, or ctx is done.
func (b *batcher) finish(ctx context.Context, status taskStatus) {
	delay := firstRetryDelay
	for !b.flush(ctx, &status) {
		select {
		case <-ctx.Done():
			b.log.ErrorContext(ctx, "agent: could not send final task status", "task", b.taskID, "error", ctx.Err())
			return
		case <-time.After(delay):
		}
		delay = min(2*delay, maxRetryDelay)
	}
}

// lineWriter splits what a program writes into lines. Only one goroutine
// can call Write. exec.Cmd uses one goroutine per stream.
type lineWriter struct {
	emit func(string)
	buf  []byte
}

func (w *lineWriter) Write(p []byte) (int, error) {
	w.buf = append(w.buf, p...)
	start := 0
	for {
		rest := w.buf[start:]
		i := bytes.IndexByte(rest, '\n')
		if i < 0 {
			if len(rest) < maxLineSize {
				break
			}
			i = maxLineSize
			w.emit(string(rest[:i]))
			start += i
			continue
		}
		w.emit(string(bytes.TrimSuffix(rest[:i], []byte("\r"))))
		start += i + 1
	}
	w.buf = append(w.buf[:0], w.buf[start:]...)
	return len(p), nil
}

// Close emits the last line if it does not end with a new line.
func (w *lineWriter) Close() error {
	if len(w.buf) > 0 {
		w.emit(string(bytes.TrimSuffix(w.buf, []byte("\r"))))
		w.buf = w.buf[:0]
	}
	return nil
}
