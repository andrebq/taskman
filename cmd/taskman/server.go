package main

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/urfave/cli/v3"

	"github.com/andrebq/taskman/api"
	iauth "github.com/andrebq/taskman/internal/auth"
	sauth "github.com/andrebq/taskman/server/auth"
	"github.com/andrebq/taskman/server/tasks"
)

const (
	envServerListen          = "TASKMAN_SERVER_LISTEN"
	envServerDB              = "TASKMAN_SERVER_DB"
	envServerPublicURL       = "TASKMAN_SERVER_PUBLIC_URL"
	envServerIssuer          = "TASKMAN_SERVER_ISSUER"
	envServerAPIAudience     = "TASKMAN_SERVER_API_AUDIENCE"
	envServerAccessTokenTTL  = "TASKMAN_SERVER_ACCESS_TOKEN_TTL"
	envServerKeyGrace        = "TASKMAN_SERVER_KEY_GRACE"
	envServerShutdownTimeout = "TASKMAN_SERVER_SHUTDOWN_TIMEOUT"
)

// serverConfig has the settings of "taskman server run".
type serverConfig struct {
	Listen          string
	DB              string
	PublicURL       string
	Issuer          string
	APIAudience     string
	AccessTokenTTL  time.Duration
	KeyGrace        time.Duration
	ShutdownTimeout time.Duration
}

func serverCommand() *cli.Command {
	cfg := &serverConfig{}
	return &cli.Command{
		Name:  "server",
		Usage: "the taskman server",
		Commands: []*cli.Command{
			{
				Name:  "run",
				Usage: "run the token endpoint and the task API",
				Description: "The key that signs access tokens comes from the seed in $" + sauth.EnvSeed + ".\n" +
					"The server keeps clients, tasks and task output in one sqlite database.",
				Flags:  cfg.flags(),
				Action: cfg.run,
			},
			registryCommand(),
		},
	}
}

func (c *serverConfig) flags() []cli.Flag {
	return []cli.Flag{
		&cli.StringFlag{
			Name:        "listen",
			Usage:       "TCP address of the HTTP server",
			Value:       ":8080",
			Sources:     cli.EnvVars(envServerListen),
			Destination: &c.Listen,
		},
		dbFlag(&c.DB),
		&cli.StringFlag{
			Name:        "public-url",
			Usage:       "base URL that agents use to reach the server, for example https://taskman.example.com",
			Required:    true,
			Sources:     cli.EnvVars(envServerPublicURL),
			Destination: &c.PublicURL,
			Validator:   validateHTTPURL,
		},
		&cli.StringFlag{
			Name:        "issuer",
			Usage:       "\"iss\" claim of the access tokens (default: --public-url)",
			Sources:     cli.EnvVars(envServerIssuer),
			Destination: &c.Issuer,
		},
		&cli.StringFlag{
			Name:        "api-audience",
			Usage:       "\"aud\" claim that the task API requires in access tokens (default: --public-url)",
			Sources:     cli.EnvVars(envServerAPIAudience),
			Destination: &c.APIAudience,
		},
		&cli.DurationFlag{
			Name:        "access-token-ttl",
			Usage:       "lifetime of access tokens, for clients that do not set their own",
			Value:       15 * time.Minute,
			Sources:     cli.EnvVars(envServerAccessTokenTTL),
			Destination: &c.AccessTokenTTL,
			Validator:   positiveDuration,
		},
		&cli.DurationFlag{
			Name:        "key-grace",
			Usage:       "how long the public keys of old signing keys still verify tokens; use a value not shorter than the longest access token TTL",
			Value:       time.Hour,
			Sources:     cli.EnvVars(envServerKeyGrace),
			Destination: &c.KeyGrace,
			Validator:   positiveDuration,
		},
		&cli.DurationFlag{
			Name:        "shutdown-timeout",
			Usage:       "how long the server waits for open requests when it stops",
			Value:       30 * time.Second,
			Sources:     cli.EnvVars(envServerShutdownTimeout),
			Destination: &c.ShutdownTimeout,
			Validator:   positiveDuration,
		},
	}
}

// environ returns the settings of c as the environment variables that
// flags reads.
func (c *serverConfig) environ() []envVar {
	return []envVar{
		{envServerListen, c.Listen},
		{envServerDB, c.DB},
		{envServerPublicURL, c.PublicURL},
		{envServerIssuer, c.Issuer},
		{envServerAPIAudience, c.APIAudience},
		{envServerAccessTokenTTL, c.AccessTokenTTL.String()},
		{envServerKeyGrace, c.KeyGrace.String()},
		{envServerShutdownTimeout, c.ShutdownTimeout.String()},
	}
}

func (c *serverConfig) run(ctx context.Context, _ *cli.Command) error {
	key, err := sauth.KeyFromEnv(os.Getenv)
	if err != nil {
		return err
	}
	log := slog.Default()
	publicURL := strings.TrimSuffix(c.PublicURL, "/")

	authStore, err := sauth.Open(ctx, c.DB, sauth.Options{
		Issuer:     cmp.Or(c.Issuer, publicURL),
		SigningKey: key,
		KeyGrace:   c.KeyGrace,
		Logger:     log,
	})
	if err != nil {
		return err
	}
	defer authStore.Close()
	taskStore, err := tasks.Open(ctx, c.DB)
	if err != nil {
		return err
	}
	defer taskStore.Close()

	srv := &iauth.Server{
		Audience:            publicURL + "/token",
		Keys:                authStore,
		Signers:             authStore,
		Replay:              authStore,
		VerificationKeys:    authStore,
		AccessTokenIssuer:   authStore.Issuer(),
		AccessTokenAudience: apiAudience(c.APIAudience, publicURL),
		AccessTokenTTL:      c.AccessTokenTTL,
		Logger:              log,
	}
	apiMux := http.NewServeMux()
	(&api.Handler{Tasks: taskStore, Outputs: taskStore, Logger: log}).Register(apiMux)
	mux := http.NewServeMux()
	mux.HandleFunc("POST /token", srv.Exchange)
	mux.Handle("/", srv.Middleware(apiMux))

	hs := &http.Server{
		Addr:              c.Listen,
		Handler:           mux,
		ReadHeaderTimeout: 10 * time.Second,
		ErrorLog:          slog.NewLogLogger(log.Handler(), slog.LevelWarn),
	}
	errc := make(chan error, 1)
	go func() { errc <- hs.ListenAndServe() }()
	log.InfoContext(ctx, "server: started", "listen", c.Listen, "publicURL", publicURL, "db", c.DB)

	select {
	case err := <-errc:
		return err
	case <-ctx.Done():
	}
	log.InfoContext(ctx, "server: stopping")
	sctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), c.ShutdownTimeout)
	defer cancel()
	if err := hs.Shutdown(sctx); err != nil {
		return fmt.Errorf("server: shutdown: %w", err)
	}
	return nil
}

func serverInstallSystemdCommand() *cli.Command {
	server := &serverConfig{}
	sd := &systemdConfig{}
	return &cli.Command{
		Name:  "install-systemd",
		Usage: "write a systemd unit and an environment file for \"taskman server run\"",
		Description: "The server flags go into the environment file. The command also puts a new random\n" +
			"$" + sauth.EnvSeed + " in that file. It never replaces an environment file that exists.",
		Flags: append(sd.flags("taskman-server"), server.flags()...),
		Action: func(_ context.Context, cmd *cli.Command) error {
			return sd.install(cmd.Root().Writer, &unit{
				Description: "taskman server",
				Args:        []string{"server", "run"},
				Env:         server.environ(),
				SeedVar:     sauth.EnvSeed,
				Service: []string{
					"NoNewPrivileges=yes",
					"ProtectSystem=strict",
					"ProtectHome=yes",
					"PrivateTmp=yes",
					"PrivateDevices=yes",
				},
				Notes: []string{
					"The seed in " + sauth.EnvSeed + " signs the access tokens. Keep it secret.",
					"If you change the seed, the server rotates its signing key.",
					"The database is in /var/lib/" + sd.Name + " when --db is a relative path.",
				},
			})
		},
	}
}

func validateHTTPURL(s string) error {
	u, err := url.Parse(s)
	if err != nil {
		return err
	}
	if (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return fmt.Errorf("%q is not an http or https URL", s)
	}
	if u.RawQuery != "" || u.Fragment != "" {
		return fmt.Errorf("%q must not have a query or a fragment", s)
	}
	return nil
}

func positiveDuration(d time.Duration) error {
	if d <= 0 {
		return errors.New("duration must be positive")
	}
	return nil
}
