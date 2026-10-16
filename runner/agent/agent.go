// Package agent runs tasks that it gets from the API in package api.
//
// The agent signs in with an Ed25519 key (see KeyFromEnv), asks the server
// for its tasks at an interval, runs each new task with the driver that
// TaskDef.Driver names, and sends the output of the task to the server in
// batches.
package agent

import (
	"context"
	"crypto"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/andrebq/taskman/internal/auth"
	"github.com/andrebq/taskman/runner"
)

const (
	defaultSubject       = "taskman-agent"
	defaultPollInterval  = 5 * time.Second
	defaultFinishTimeout = 30 * time.Second
)

type Agent struct {
	BaseURL       string
	Key           crypto.Signer
	TokenURL      string
	Subject       string
	Scopes        []string
	PollInterval  time.Duration
	MaxConcurrent int
	Drivers       map[string]Driver
	FinishTimeout time.Duration
	Transport     http.RoundTripper
	Logger        *slog.Logger
}

// Run asks the server for tasks and runs them until ctx is done. When ctx is
// done, Run stops the running tasks, waits for them to send their final
// status, and returns ctx.Err().
func (a *Agent) Run(ctx context.Context) error {
	if a.BaseURL == "" {
		return errors.New("agent: BaseURL is not set")
	}
	if a.Key == nil {
		return errors.New("agent: Key is not set")
	}
	baseURL := strings.TrimSuffix(a.BaseURL, "/")
	tokenURL := a.TokenURL
	if tokenURL == "" {
		tokenURL = baseURL + "/token"
	}
	subject := a.Subject
	if subject == "" {
		subject = defaultSubject
	}
	client := &apiClient{
		baseURL: baseURL,
		auth:    &auth.Client{TokenURL: tokenURL, Subject: subject, Key: a.Key, Transport: a.Transport},
		scopes:  a.Scopes,
		http:    &http.Client{Transport: a.Transport},
	}
	// Check the key before the first poll, so that a bad key fails fast.
	if _, err := client.auth.IdentityToken(); err != nil {
		return err
	}

	r := &run{
		agent:   a,
		client:  client,
		log:     a.logger(),
		slots:   make(chan struct{}, max(a.MaxConcurrent, 1)),
		running: map[string]bool{},
		done:    map[string]bool{},
	}
	defer r.wg.Wait()

	// TODO: move this to a internal package that contains the positiveOrDefault from internal/auth
	interval := a.PollInterval
	if interval <= 0 {
		interval = defaultPollInterval
	}
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		r.poll(ctx)
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-t.C:
		}
	}
}

func (a *Agent) logger() *slog.Logger {
	if a.Logger != nil {
		return a.Logger
	}
	return slog.Default()
}

func (a *Agent) driver(name string) (Driver, bool) {
	d, ok := a.Drivers[name]
	return d, ok
}

// run is the state of one call to Agent.Run.
type run struct {
	agent  *Agent
	client *apiClient
	log    *slog.Logger
	slots  chan struct{}
	wg     sync.WaitGroup

	mu sync.Mutex
	// running has the tasks that run now. done has the tasks that stopped
	// and that the server still lists. The agent does not run them again.
	running map[string]bool
	done    map[string]bool
}

func (r *run) poll(ctx context.Context) {
	tasks, err := r.client.ListTasks(ctx)
	if err != nil {
		if ctx.Err() == nil {
			r.log.WarnContext(ctx, "agent: could not get tasks", "error", err)
		}
		return
	}

	listed := make(map[string]bool, len(tasks))
	for _, t := range tasks {
		listed[t.ID] = true
	}
	r.mu.Lock()
	// Forget the stopped tasks that the server does not list any more.
	for id := range r.done {
		if !listed[id] {
			delete(r.done, id)
		}
	}
	r.mu.Unlock()

	for _, task := range tasks {
		if task.ID == "" {
			r.log.WarnContext(ctx, "agent: server sent a task without id")
			continue
		}
		r.mu.Lock()
		skip := r.running[task.ID] || r.done[task.ID]
		r.mu.Unlock()
		if skip {
			continue
		}
		select {
		case r.slots <- struct{}{}:
		default:
			return // all slots are in use, try again at the next poll
		}
		r.mu.Lock()
		r.running[task.ID] = true
		r.mu.Unlock()
		r.wg.Go(func() {
			defer func() { <-r.slots }()
			r.runTask(ctx, task)
			r.mu.Lock()
			delete(r.running, task.ID)
			r.done[task.ID] = true
			r.mu.Unlock()
		})
	}
}

func (r *run) runTask(ctx context.Context, task runner.TaskDef) {
	log := r.log.With("task", task.ID, "driver", task.Driver)
	log.InfoContext(ctx, "agent: task started")

	b := newBatcher(task.ID, r.client, log)
	stdout := &lineWriter{emit: b.addStdout}
	stderr := &lineWriter{emit: b.addStderr}
	stop := make(chan struct{})
	stopped := make(chan struct{})
	go func() {
		defer close(stopped)
		b.run(ctx, stop)
	}()

	var status taskStatus
	if d, ok := r.agent.driver(task.Driver); ok {
		exitCode, err := d.Run(ctx, task, stdout, stderr)
		status.exitCode = exitCode
		if err != nil {
			status.err = err.Error()
		}
	} else {
		status.exitCode = -1
		status.err = fmt.Sprintf("agent: unknown driver %q", task.Driver)
	}
	stdout.Close()
	stderr.Close()
	close(stop)
	<-stopped

	// Send the final status also when ctx is done, because the agent
	// stops, so the server knows that the task did not complete.
	timeout := r.agent.FinishTimeout
	if timeout <= 0 {
		timeout = defaultFinishTimeout
	}
	fctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), timeout)
	defer cancel()
	b.finish(fctx, status)
	log.InfoContext(ctx, "agent: task stopped", "exitCode", status.exitCode, "error", status.err)
}
