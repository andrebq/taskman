package agent

import (
	"context"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"os/exec"
	"slices"
	"strings"
	"time"

	"github.com/andrebq/taskman/runner"
)

// DriverRawExec is the name of the RawExec driver in TaskDef.Driver.
const DriverRawExec = "raw_exec"

const defaultWaitDelay = 5 * time.Second

type Driver interface {
	Run(ctx context.Context, task runner.TaskDef, stdout, stderr io.Writer) (exitCode int, err error)
}

type RawExec struct {
	WaitDelay time.Duration
	PassEnv   []string
	FilterEnv func(name, value string) bool
}

// DefaultPassEnv is the list of variables that RawExec passes to the
// program when RawExec.PassEnv is nil.
var DefaultPassEnv = []string{
	"PATH", "HOME", "SHELL", "USER", "LOGNAME",
	"LANG", "LC_ALL", "TZ", "TMPDIR", "TERM",
}

func (d RawExec) environ(taskEnv map[string]string) ([]string, error) {
	vars := map[string]string{}
	// TODO: revist this logic to improve security
	for name, value := range taskEnv {
		if name == "" || strings.ContainsAny(name, "=\x00") {
			return nil, fmt.Errorf("agent: task env has a bad variable name %q", name)
		}
		if strings.ContainsRune(value, 0) {
			return nil, fmt.Errorf("agent: task env variable %q has a NUL byte", name)
		}
		if d.FilterEnv == nil || d.FilterEnv(name, value) {
			vars[name] = value
		}
	}
	pass := d.PassEnv
	if pass == nil {
		pass = DefaultPassEnv
	}
	for _, name := range pass {
		if value, ok := os.LookupEnv(name); ok {
			vars[name] = value
		}
	}
	env := []string{}
	for _, name := range slices.Sorted(maps.Keys(vars)) {
		env = append(env, fmt.Sprintf("%s=%s", name, vars[name]))
	}
	return env, nil
}

func (d RawExec) Run(ctx context.Context, task runner.TaskDef, stdout, stderr io.Writer) (int, error) {
	if len(task.Arguments) == 0 || task.Arguments[0] == "" {
		return -1, errors.New("agent: raw_exec needs the program in arguments[0]")
	}
	env, err := d.environ(task.Env)
	if err != nil {
		return -1, err
	}
	cmd := exec.CommandContext(ctx, task.Arguments[0], task.Arguments[1:]...)
	cmd.Env = env
	cmd.Stdin = strings.NewReader(task.Input)
	cmd.Stdout = stdout
	cmd.Stderr = stderr
	cmd.WaitDelay = d.WaitDelay
	// TODO: replace with a generic implementation of positiveOrDefault
	if cmd.WaitDelay <= 0 {
		cmd.WaitDelay = defaultWaitDelay
	}
	err = cmd.Run()
	if ctx.Err() != nil {
		return -1, ctx.Err()
	}
	var exitErr *exec.ExitError
	if errors.As(err, &exitErr) && exitErr.Exited() {
		return exitErr.ExitCode(), nil
	}
	if err != nil {
		return -1, err
	}
	return 0, nil
}
