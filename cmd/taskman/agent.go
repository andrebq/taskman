package main

import (
	"context"
	"crypto"
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/urfave/cli/v3"

	iauth "github.com/andrebq/taskman/internal/auth"
	"github.com/andrebq/taskman/runner/agent"
)

const (
	envAgentServerURL     = "TASKMAN_AGENT_SERVER_URL"
	envAgentTokenURL      = "TASKMAN_AGENT_TOKEN_URL"
	envAgentSubject       = "TASKMAN_AGENT_SUBJECT"
	envAgentScopes        = "TASKMAN_AGENT_SCOPES"
	envAgentPollInterval  = "TASKMAN_AGENT_POLL_INTERVAL"
	envAgentMaxConcurrent = "TASKMAN_AGENT_MAX_CONCURRENT"
	envAgentFinishTimeout = "TASKMAN_AGENT_FINISH_TIMEOUT"
	envAgentPassEnv       = "TASKMAN_AGENT_PASS_ENV"
)

// agentConfig has the settings of "taskman agent run".
type agentConfig struct {
	ServerURL     string
	TokenURL      string
	Subject       string
	Scopes        []string
	PollInterval  time.Duration
	MaxConcurrent int
	FinishTimeout time.Duration
	PassEnv       []string
}

func agentCommand() *cli.Command {
	cfg := &agentConfig{}
	return &cli.Command{
		Name:  "agent",
		Usage: "the taskman agent",
		Commands: []*cli.Command{
			{
				Name:  "run",
				Usage: "get tasks from the server and run them",
				Description: "The agent key comes from the seed in $" + agent.EnvSeed + ".\n" +
					"The server must know the public key of the agent before the agent can get tasks.",
				Flags:  cfg.flags(),
				Action: cfg.run,
			},
			{
				Name:  "pubkey",
				Usage: "write the public key of the agent",
				Description: "The agent key comes from the seed in $" + agent.EnvSeed + ".\n" +
					"Give the public key to \"taskman server registry new-agent --pubkey\".",
				Action: func(_ context.Context, cmd *cli.Command) error {
					pub, err := agentPublicKey()
					if err != nil {
						return err
					}
					fmt.Fprintln(cmd.Root().Writer, base64.RawURLEncoding.EncodeToString(pub))
					return nil
				},
			},
		},
	}
}

// agentPublicKey returns the public key of the key that the seed in
// agent.EnvSeed gives.
func agentPublicKey() (ed25519.PublicKey, error) {
	key, err := agent.KeyFromEnv(os.Getenv)
	if err != nil {
		return nil, err
	}
	return publicKeyOf(key)
}

func publicKeyOf(key crypto.Signer) (ed25519.PublicKey, error) {
	pub, ok := key.Public().(ed25519.PublicKey)
	if !ok {
		return nil, fmt.Errorf("agent key is %T, want ed25519", key.Public())
	}
	return pub, nil
}

func (c *agentConfig) flags() []cli.Flag {
	return []cli.Flag{
		&cli.StringFlag{
			Name:        "server-url",
			Usage:       "base URL of the taskman server, for example https://taskman.example.com",
			Required:    true,
			Sources:     cli.EnvVars(envAgentServerURL),
			Destination: &c.ServerURL,
			Validator:   validateHTTPURL,
		},
		&cli.StringFlag{
			Name:        "token-url",
			Usage:       "URL of the token endpoint (default: --server-url + /token)",
			Sources:     cli.EnvVars(envAgentTokenURL),
			Destination: &c.TokenURL,
		},
		&cli.StringFlag{
			Name:        "subject",
			Usage:       "\"sub\" claim of the identity token",
			Value:       "taskman-agent",
			Sources:     cli.EnvVars(envAgentSubject),
			Destination: &c.Subject,
		},
		&cli.StringSliceFlag{
			Name:        "scope",
			Usage:       "scope to request in the access token, use more than once for more scopes",
			Value:       []string{"tasks"},
			Sources:     cli.EnvVars(envAgentScopes),
			Destination: &c.Scopes,
		},
		&cli.DurationFlag{
			Name:        "poll-interval",
			Usage:       "how often the agent asks the server for tasks",
			Value:       5 * time.Second,
			Sources:     cli.EnvVars(envAgentPollInterval),
			Destination: &c.PollInterval,
			Validator:   positiveDuration,
		},
		&cli.IntFlag{
			Name:        "max-concurrent",
			Usage:       "maximum number of tasks that run at the same time",
			Value:       1,
			Sources:     cli.EnvVars(envAgentMaxConcurrent),
			Destination: &c.MaxConcurrent,
			Validator: func(n int) error {
				if n < 1 {
					return errors.New("must be 1 or more")
				}
				return nil
			},
		},
		&cli.DurationFlag{
			Name:        "finish-timeout",
			Usage:       "how long the agent tries to send the final status of a task",
			Value:       30 * time.Second,
			Sources:     cli.EnvVars(envAgentFinishTimeout),
			Destination: &c.FinishTimeout,
			Validator:   positiveDuration,
		},
		&cli.StringSliceFlag{
			Name:        "pass-env",
			Usage:       "environment variable of the agent to give to raw_exec tasks, use more than once for more variables (default: " + strings.Join(agent.DefaultPassEnv, ",") + ")",
			Sources:     cli.EnvVars(envAgentPassEnv),
			Destination: &c.PassEnv,
		},
	}
}

// environ returns the settings of c as the environment variables that
// flags reads.
func (c *agentConfig) environ() []envVar {
	return []envVar{
		{envAgentServerURL, c.ServerURL},
		{envAgentTokenURL, c.TokenURL},
		{envAgentSubject, c.Subject},
		{envAgentScopes, strings.Join(c.Scopes, ",")},
		{envAgentPollInterval, c.PollInterval.String()},
		{envAgentMaxConcurrent, strconv.Itoa(c.MaxConcurrent)},
		{envAgentFinishTimeout, c.FinishTimeout.String()},
		{envAgentPassEnv, strings.Join(c.PassEnv, ",")},
	}
}

func (c *agentConfig) run(ctx context.Context, _ *cli.Command) error {
	key, err := agent.KeyFromEnv(os.Getenv)
	if err != nil {
		return err
	}
	pub, err := publicKeyOf(key)
	if err != nil {
		return err
	}
	// Log the identity first, so that an operator can register the agent
	// with "taskman server registry new-agent --pubkey".
	slog.InfoContext(ctx, "agent: identity",
		"clientID", iauth.ClientID(pub),
		"publicKey", base64.RawURLEncoding.EncodeToString(pub))
	a := &agent.Agent{
		BaseURL:       c.ServerURL,
		Key:           key,
		TokenURL:      c.TokenURL,
		Subject:       c.Subject,
		Scopes:        c.Scopes,
		PollInterval:  c.PollInterval,
		MaxConcurrent: c.MaxConcurrent,
		FinishTimeout: c.FinishTimeout,
		Drivers: map[string]agent.Driver{
			agent.DriverRawExec: agent.RawExec{PassEnv: c.PassEnv},
		},
	}
	// Run returns ctx.Err() after a signal stops it. That is a clean stop.
	if err := a.Run(ctx); err != nil && !errors.Is(err, context.Canceled) {
		return err
	}
	return nil
}

func agentInstallSystemdCommand() *cli.Command {
	ag := &agentConfig{}
	sd := &systemdConfig{}
	return &cli.Command{
		Name:  "install-systemd",
		Usage: "write a systemd unit and an environment file for \"taskman agent run\"",
		Description: "The agent flags go into the environment file. The command also puts a new random\n" +
			"$" + agent.EnvSeed + " in that file. It never replaces an environment file that exists.",
		Flags: append(sd.flags("taskman-agent"), ag.flags()...),
		Action: func(_ context.Context, cmd *cli.Command) error {
			return sd.install(cmd.Root().Writer, &unit{
				Description: "taskman agent",
				Args:        []string{"agent", "run"},
				Env:         ag.environ(),
				SeedVar:     agent.EnvSeed,
				Service: []string{
					// SIGTERM goes to the agent only. The agent stops its
					// tasks and sends their final status before it exits.
					"KillMode=mixed",
					fmt.Sprintf("TimeoutStopSec=%d", int((ag.FinishTimeout + 30*time.Second).Seconds())),
				},
				Notes: []string{
					"The seed in " + agent.EnvSeed + " is the identity of the agent. Keep it secret.",
					"If you lose or change the seed, you must register the agent again on the server.",
					"The server must know the public key of the agent before the agent can get tasks.",
					"Tasks run as the service user, in /var/lib/" + sd.Name + ".",
				},
			})
		},
	}
}
