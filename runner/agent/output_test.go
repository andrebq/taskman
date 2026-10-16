package agent

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/andrebq/taskman/runner"
)

func discardLogger() *slog.Logger { return slog.New(slog.NewTextHandler(io.Discard, nil)) }

type recordingUploader struct {
	mu   sync.Mutex
	outs []*runner.TaskOutput
	errs []error // returned by the next calls, in order
}

func (u *recordingUploader) UploadOutput(_ context.Context, out *runner.TaskOutput) error {
	u.mu.Lock()
	defer u.mu.Unlock()
	if len(u.errs) > 0 {
		err := u.errs[0]
		u.errs = u.errs[1:]
		if err != nil {
			return err
		}
	}
	u.outs = append(u.outs, out)
	return nil
}

func (u *recordingUploader) batches() []*runner.TaskOutput {
	u.mu.Lock()
	defer u.mu.Unlock()
	return slices.Clone(u.outs)
}

func waitFor(t *testing.T, timeout time.Duration, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatal("condition not met before timeout")
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestLineWriter(t *testing.T) {
	var lines []string
	w := &lineWriter{emit: func(s string) { lines = append(lines, s) }}
	io.WriteString(w, "a\nb")
	io.WriteString(w, "c\r\n\n")
	long := strings.Repeat("x", maxLineSize+3)
	io.WriteString(w, long)
	io.WriteString(w, "\nlast")
	w.Close()

	want := []string{"a", "bc", "", strings.Repeat("x", maxLineSize), "xxx", "last"}
	if !slices.Equal(lines, want) {
		t.Fatalf("lines = %q, want %q", lines, want)
	}
}

func TestBatcherSendsEveryTenLines(t *testing.T) {
	up := &recordingUploader{}
	b := newBatcher("t1", up, discardLogger())
	stop := make(chan struct{})
	go b.run(t.Context(), stop)
	defer close(stop)

	for i := range 10 {
		b.addStdout(strconv.Itoa(i))
	}
	// The batch must arrive before the 1 second timer.
	waitFor(t, 500*time.Millisecond, func() bool { return len(up.batches()) == 1 })
	got := up.batches()[0]
	if len(got.Stdout) != 10 || got.Stdout[9].Idx != 9 || got.Done {
		t.Fatalf("batch = %+v", got)
	}
}

func TestBatcherSendsEverySecond(t *testing.T) {
	up := &recordingUploader{}
	b := newBatcher("t1", up, discardLogger())
	stop := make(chan struct{})
	go b.run(t.Context(), stop)
	defer close(stop)

	b.addStdout("out")
	b.addStderr("err")
	waitFor(t, 2*batchInterval, func() bool { return len(up.batches()) == 1 })
	got := up.batches()[0]
	if len(got.Stdout) != 1 || len(got.Stderr) != 1 || got.Stderr[0].Content != "err" {
		t.Fatalf("batch = %+v", got)
	}
}

func TestBatcherKeepsLinesAfterTransientError(t *testing.T) {
	up := &recordingUploader{errs: []error{errors.New("connection refused")}}
	b := newBatcher("t1", up, discardLogger())
	b.addStdout("a")
	if b.flush(t.Context(), nil) {
		t.Fatal("flush reported success after an error")
	}
	b.addStdout("b")
	b.finish(t.Context(), taskStatus{exitCode: 2})

	got := up.batches()
	if len(got) != 1 {
		t.Fatalf("got %d batches, want 1", len(got))
	}
	if len(got[0].Stdout) != 2 || got[0].Stdout[0].Content != "a" || got[0].Stdout[1].Idx != 1 {
		t.Fatalf("stdout = %+v", got[0].Stdout)
	}
	if !got[0].Done || got[0].ExitCode != 2 {
		t.Fatalf("final = %+v", got[0])
	}
}

func TestBatcherDropsRejectedBatch(t *testing.T) {
	up := &recordingUploader{errs: []error{&statusError{Status: http.StatusUnprocessableEntity}}}
	b := newBatcher("t1", up, discardLogger())
	b.addStdout("a")
	if !b.flush(t.Context(), nil) {
		t.Fatal("flush must not retry a rejected batch")
	}
	b.finish(t.Context(), taskStatus{})
	got := up.batches()
	if len(got) != 1 || len(got[0].Stdout) != 0 || !got[0].Done {
		t.Fatalf("batches = %+v", got)
	}
}

func TestBatcherDropsOldestLines(t *testing.T) {
	b := newBatcher("t1", &recordingUploader{}, discardLogger())
	for i := range maxPendingLines + 5 {
		b.addStdout(strconv.Itoa(i))
	}
	out := b.snapshot()
	if len(out.Stdout) != maxPendingLines || out.Stdout[0].Idx != 5 {
		t.Fatalf("len = %d, first idx = %d", len(out.Stdout), out.Stdout[0].Idx)
	}
}
