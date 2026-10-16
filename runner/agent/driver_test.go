package agent

import (
	"io"
	"slices"
	"strings"
	"testing"

	"github.com/andrebq/taskman/runner"
)

func runEnv(t *testing.T, d RawExec, taskEnv ...map[string]string) []string {
	t.Helper()
	task := runner.TaskDef{Arguments: []string{"/usr/bin/env"}}
	if len(taskEnv) > 0 {
		task.Env = taskEnv[0]
	}
	var lines []string
	w := &lineWriter{emit: func(s string) { lines = append(lines, s) }}
	code, err := d.Run(t.Context(), task, w, &strings.Builder{})
	w.Close()
	if err != nil || code != 0 {
		t.Fatalf("code = %d, err = %v", code, err)
	}
	return lines
}

func TestRawExecPassEnv(t *testing.T) {
	t.Setenv("TASKMAN_PASS", "yes")
	t.Setenv("TASKMAN_BLOCK", "no")
	t.Setenv("HOME", "/home/test")

	got := runEnv(t, RawExec{PassEnv: []string{"TASKMAN_PASS", "TASKMAN_UNSET"}})
	if !slices.Equal(got, []string{"TASKMAN_PASS=yes"}) {
		t.Fatalf("custom PassEnv: env = %q", got)
	}

	if got := runEnv(t, RawExec{PassEnv: []string{}}); len(got) != 0 {
		t.Fatalf("empty PassEnv: env = %q, want empty", got)
	}

	got = runEnv(t, RawExec{})
	if !slices.Contains(got, "HOME=/home/test") || slices.Contains(got, "TASKMAN_BLOCK=no") {
		t.Fatalf("default PassEnv: env = %q", got)
	}
}

func TestRawExecTaskEnv(t *testing.T) {
	t.Setenv("HOME", "/home/agent")

	d := RawExec{
		PassEnv:   []string{"HOME"},
		FilterEnv: func(name, _ string) bool { return name != "LD_PRELOAD" },
	}
	got := runEnv(t, d, map[string]string{
		"APP_MODE":   "test",
		"HOME":       "/home/task",
		"LD_PRELOAD": "/tmp/evil.so",
	})
	want := []string{"APP_MODE=test", "HOME=/home/agent"}
	if !slices.Equal(got, want) {
		t.Fatalf("env = %q, want %q", got, want)
	}
}

func TestRawExecBadTaskEnv(t *testing.T) {
	for _, env := range []map[string]string{
		{"": "x"},
		{"A=B": "x"},
		{"A": "x\x00y"},
	} {
		task := runner.TaskDef{Arguments: []string{"/usr/bin/env"}, Env: env}
		if _, err := (RawExec{}).Run(t.Context(), task, io.Discard, io.Discard); err == nil {
			t.Fatalf("no error for env %q", env)
		}
	}
}
