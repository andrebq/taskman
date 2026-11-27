package main

import (
	"bytes"
	"cmp"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/urfave/cli/v3"
	"golang.org/x/term"

	iauth "github.com/andrebq/taskman/internal/auth"
	"github.com/andrebq/taskman/runner"
	"github.com/andrebq/taskman/runner/agent"
	sauth "github.com/andrebq/taskman/server/auth"
	"github.com/andrebq/taskman/server/tasks"
)

const maxTaskSize = 1 << 20

func registryCommand() *cli.Command {
	return &cli.Command{
		Name:  "registry",
		Usage: "manage the agents and the tasks in the server database",
		Description: "These commands change the database directly. They do not need the seed,\n" +
			"and the server can run at the same time.",
		Commands: []*cli.Command{
			newAgentCommand(),
			newTaskCommand(),
			showTaskCommand(),
		},
	}
}

// newAgentConfig has the settings of "taskman server registry new-agent".
type newAgentConfig struct {
	DB          string
	PublicKey   ed25519.PublicKey
	Name        string
	PublicURL   string
	APIAudience string
	Subjects    []string
	Scopes      []string
}

func newAgentCommand() *cli.Command {
	cfg := &newAgentConfig{}
	return &cli.Command{
		Name:  "new-agent",
		Usage: "register the public key of an agent, so that the agent can get access tokens",
		Description: "\"taskman agent run\" logs its public key and client ID when it starts.\n" +
			"The access tokens of the agent get the audience of the task API. Give the same\n" +
			"--public-url or --api-audience that the server uses.",
		Flags: []cli.Flag{
			dbFlag(&cfg.DB),
			publicKeyFlag("pubkey", "public key of the agent", &cfg.PublicKey),
			&cli.StringFlag{
				Name:        "name",
				Usage:       "label for operators; the server does not use it",
				Destination: &cfg.Name,
			},
			&cli.StringFlag{
				Name:        "public-url",
				Usage:       "base URL of the server; the default audience of the task API",
				Sources:     cli.EnvVars(envServerPublicURL),
				Destination: &cfg.PublicURL,
				Validator:   validateHTTPURL,
			},
			&cli.StringFlag{
				Name:        "api-audience",
				Usage:       "audience of the task API (default: --public-url)",
				Sources:     cli.EnvVars(envServerAPIAudience),
				Destination: &cfg.APIAudience,
			},
			&cli.StringSliceFlag{
				Name:        "subject",
				Usage:       "\"sub\" claim that the agent can use, use more than once for more subjects",
				Value:       []string{"taskman-agent"},
				Destination: &cfg.Subjects,
			},
			&cli.StringSliceFlag{
				Name:        "scope",
				Usage:       "scope that the agent can request, use more than once for more scopes",
				Value:       []string{"tasks"},
				Destination: &cfg.Scopes,
			},
		},
		Action: cfg.run,
	}
}

func (c *newAgentConfig) run(ctx context.Context, cmd *cli.Command) error {
	aud := apiAudience(c.APIAudience, c.PublicURL)
	if aud == "" {
		return errors.New("set --public-url or --api-audience: the access tokens of the agent need the audience of the task API")
	}
	reg, err := sauth.OpenRegistry(ctx, c.DB)
	if err != nil {
		return err
	}
	defer reg.Close()
	clientID := iauth.ClientID(c.PublicKey)
	if _, err := reg.GetClient(ctx, c.PublicKey); err == nil {
		return fmt.Errorf("agent %s is already registered", clientID)
	} else if !errors.Is(err, sauth.ErrNotFound) {
		return err
	}
	err = reg.PutClient(ctx, &sauth.Client{
		PublicKey:        c.PublicKey,
		Name:             c.Name,
		Subjects:         c.Subjects,
		Scopes:           c.Scopes,
		Audiences:        []string{aud},
		DefaultAudiences: []string{aud},
	})
	if err != nil {
		return err
	}
	fmt.Fprintf(cmd.Root().Writer, "Registered agent %s\n", clientID)
	return nil
}

// newTaskConfig has the settings of "taskman server registry new-task".
type newTaskConfig struct {
	DB    string
	Agent ed25519.PublicKey
}

func newTaskCommand() *cli.Command {
	cfg := &newTaskConfig{}
	return &cli.Command{
		Name:      "new-task",
		Usage:     "read a task as JSON from stdin and add it for an agent",
		UsageText: "taskman server registry new-task --agent <key> < task.json",
		Description: "The task is a JSON object. If stdin is empty or the task is not valid, the\n" +
			"command writes an example task to stdout. When \"id\" is empty, the command\n" +
			"makes a random ID.",
		Flags: []cli.Flag{
			dbFlag(&cfg.DB),
			publicKeyFlag("agent", "public key or client ID of the agent that runs the task", &cfg.Agent),
		},
		Action: cfg.run,
	}
}

func (c *newTaskConfig) run(ctx context.Context, cmd *cli.Command) error {
	w := cmd.Root().Writer
	task, err := readTask(cmd.Root().Reader)
	if err != nil {
		fmt.Fprintln(w, exampleTask())
		return fmt.Errorf("stdin has no valid task: %w (stdout has an example task)", err)
	}
	if task.ID == "" {
		if task.ID, err = randomTaskID(); err != nil {
			return err
		}
	}

	clientID := iauth.ClientID(c.Agent)
	reg, err := sauth.OpenRegistry(ctx, c.DB)
	if err != nil {
		return err
	}
	defer reg.Close()
	if _, err := reg.GetClient(ctx, c.Agent); errors.Is(err, sauth.ErrNotFound) {
		return fmt.Errorf("agent %s is not registered, use \"taskman server registry new-agent\" first", clientID)
	} else if err != nil {
		return err
	}

	store, err := tasks.Open(ctx, c.DB)
	if err != nil {
		return err
	}
	defer store.Close()
	if err := store.AddTask(ctx, clientID, task); err != nil {
		return err
	}
	fmt.Fprintf(w, "Added task %s for agent %s\n", task.ID, clientID)
	return nil
}

// showTaskConfig has the settings of "taskman server registry show-task".
type showTaskConfig struct {
	DB   string
	ID   string
	Wait time.Duration
}

func showTaskCommand() *cli.Command {
	cfg := &showTaskConfig{}
	return &cli.Command{
		Name:  "show-task",
		Usage: "write the status and the output of a task",
		Description: "The status is \"open\" until the agent sends the final status of the task.\n" +
			"After that, the status is \"done\" with the exit code.",
		Flags: []cli.Flag{
			dbFlag(&cfg.DB),
			&cli.StringFlag{
				Name:        "id",
				Usage:       "ID of the task",
				Required:    true,
				Destination: &cfg.ID,
			},
			&cli.DurationFlag{
				Name:        "wait",
				Usage:       "how long the command waits for an open task to be done; 0 does not wait",
				Destination: &cfg.Wait,
			},
		},
		Action: cfg.run,
	}
}

const showTaskPollInterval = 500 * time.Millisecond

func (c *showTaskConfig) run(ctx context.Context, cmd *cli.Command) error {
	store, err := tasks.Open(ctx, c.DB)
	if err != nil {
		return err
	}
	defer store.Close()

	deadline := time.Now().Add(c.Wait)
	for {
		task, err := store.GetTask(ctx, c.ID)
		if err != nil {
			return err
		}
		if !task.Open || !time.Now().Before(deadline) {
			writeTask(cmd.Root().Writer, task)
			if task.Open && c.Wait > 0 {
				return fmt.Errorf("task %s is still open after %s", c.ID, c.Wait)
			}
			return nil
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(showTaskPollInterval):
		}
	}
}

// writeTask writes the status of the task, and then its output lines in the
// order that the server received them.
func writeTask(w io.Writer, task *tasks.Task) {
	fmt.Fprintf(w, "task:   %s\n", task.Def.ID)
	fmt.Fprintf(w, "agent:  %s\n", task.ClientID)
	status := "open"
	if !task.Open {
		status = "done"
		// The upload that closed the task is the last one.
		if n := len(task.Outputs); n > 0 {
			last := task.Outputs[n-1]
			status = fmt.Sprintf("done, exit code %d", last.ExitCode)
			if last.Error != "" {
				status += fmt.Sprintf(", error: %s", last.Error)
			}
		}
	}
	fmt.Fprintf(w, "status: %s\n", status)
	for _, out := range task.Outputs {
		for _, l := range out.Stdout {
			fmt.Fprintf(w, "stdout: %s\n", l.Content)
		}
		for _, l := range out.Stderr {
			fmt.Fprintf(w, "stderr: %s\n", l.Content)
		}
	}
}

// readTask reads one runner.TaskDef as JSON from r, and checks it.
func readTask(r io.Reader) (*runner.TaskDef, error) {
	if f, ok := r.(*os.File); ok && term.IsTerminal(int(f.Fd())) {
		return nil, errors.New("stdin is a terminal, pipe the task to stdin")
	}
	data, err := io.ReadAll(io.LimitReader(r, maxTaskSize+1))
	if err != nil {
		return nil, err
	}
	if len(data) > maxTaskSize {
		return nil, fmt.Errorf("task is larger than %d bytes", maxTaskSize)
	}
	if len(bytes.TrimSpace(data)) == 0 {
		return nil, errors.New("stdin is empty")
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	var task runner.TaskDef
	if err := dec.Decode(&task); err != nil {
		return nil, err
	}
	if dec.More() {
		return nil, errors.New("stdin has more than one JSON value")
	}
	if task.Driver == "" {
		return nil, errors.New("\"driver\" is empty")
	}
	if task.Driver == agent.DriverRawExec && (len(task.Arguments) == 0 || task.Arguments[0] == "") {
		return nil, fmt.Errorf("driver %s needs the program in \"arguments\"[0]", agent.DriverRawExec)
	}
	return &task, nil
}

func exampleTask() string {
	data, err := json.MarshalIndent(&runner.TaskDef{
		ID:        "hello-1",
		Driver:    agent.DriverRawExec,
		Arguments: []string{"sh", "-c", "echo hello from $GREETING; cat"},
		Input:     "this text goes to stdin\n",
		Env:       map[string]string{"GREETING": "taskman"},
	}, "", "  ")
	if err != nil {
		panic(err) // the example is a constant value
	}
	return string(data)
}

func randomTaskID() (string, error) {
	b := make([]byte, 12)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return "task-" + hex.EncodeToString(b), nil
}

// apiAudience returns the audience of the task API. The server and
// new-agent must use the same value.
func apiAudience(apiAudience, publicURL string) string {
	return cmp.Or(apiAudience, strings.TrimSuffix(publicURL, "/"))
}

func dbFlag(dest *string) cli.Flag {
	return &cli.StringFlag{
		Name:        "db",
		Usage:       "path of the sqlite database, created if it does not exist",
		Value:       "taskman.db",
		Sources:     cli.EnvVars(envServerDB),
		Destination: dest,
	}
}

func publicKeyFlag(name, usage string, dest *ed25519.PublicKey) cli.Flag {
	return &cli.GenericFlag{
		Name:     name,
		Usage:    usage + ", in hex, base64, base64url or as a client ID (urn:taskman:ed25519:...)",
		Required: true,
		Value:    (*publicKeyValue)(dest),
	}
}

// publicKeyValue is a cli.Value that parses an Ed25519 public key into the
// ed25519.PublicKey that it points to.
type publicKeyValue ed25519.PublicKey

func (v *publicKeyValue) Set(s string) error {
	key, err := parsePublicKey(s)
	if err != nil {
		return err
	}
	*v = publicKeyValue(key)
	return nil
}

func (v *publicKeyValue) String() string {
	if v == nil || len(*v) == 0 {
		return ""
	}
	return base64.RawURLEncoding.EncodeToString(*v)
}

func (v *publicKeyValue) Get() any { return ed25519.PublicKey(*v) }

// parsePublicKey reads an Ed25519 public key in hex, base64 (padded or
// not), base64url (padded or not), or as a client ID.
func parsePublicKey(s string) (ed25519.PublicKey, error) {
	s = strings.TrimSpace(s)
	if strings.HasPrefix(s, "urn:") {
		return iauth.PublicKeyFromClientID(s)
	}
	if len(s) == hex.EncodedLen(ed25519.PublicKeySize) {
		if b, err := hex.DecodeString(s); err == nil {
			return b, nil
		}
	}
	for _, enc := range []*base64.Encoding{
		base64.RawURLEncoding, base64.URLEncoding,
		base64.RawStdEncoding, base64.StdEncoding,
	} {
		if b, err := enc.DecodeString(s); err == nil && len(b) == ed25519.PublicKeySize {
			return b, nil
		}
	}
	return nil, fmt.Errorf("%q is not an Ed25519 public key in hex, base64 or base64url", s)
}
