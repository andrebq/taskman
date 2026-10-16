// Command taskman runs the taskman server and the taskman agent, and has
// helpers to install them as systemd services.
//
// Each command keeps its settings in a config struct. The flags write into
// the fields of that struct (cli.Flag Destination), and the command action is
// a method of the struct, so the actions never look up flags by name.
package main

import (
	"context"
	"fmt"
	"os"
	"os/signal"
	"syscall"

	"github.com/urfave/cli/v3"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := newApp().Run(ctx, os.Args); err != nil {
		fmt.Fprintln(os.Stderr, "taskman:", err)
		os.Exit(1)
	}
}

func newApp() *cli.Command {
	return &cli.Command{
		Name:  "taskman",
		Usage: "run tasks on remote agents",
		Commands: []*cli.Command{
			serverCommand(),
			agentCommand(),
			helpersCommand(),
		},
	}
}

func helpersCommand() *cli.Command {
	return &cli.Command{
		Name:  "helpers",
		Usage: "install and configure taskman",
		Commands: []*cli.Command{
			{
				Name:     "server",
				Usage:    "helpers for the taskman server",
				Commands: []*cli.Command{serverInstallSystemdCommand()},
			},
			{
				Name:     "agent",
				Usage:    "helpers for the taskman agent",
				Commands: []*cli.Command{agentInstallSystemdCommand()},
			},
		},
	}
}
