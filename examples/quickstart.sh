#!/bin/sh
# Quickstart: run a taskman server and a taskman agent on this computer, and
# run one task from start to end.
#
#   1. The server starts.
#   2. The operator registers the public key of the agent.
#   3. The agent starts. It signs an identity token with its key and gets an
#      access token from the server.
#   4. The operator adds a task for the agent.
#   5. The agent gets the task at its next poll, runs it, and uploads the
#      output. The upload with "done" closes the task on the server.
#   6. The operator reads the status and the output of the task.
#
# Run it from the root of the repository:
#
#   sh examples/quickstart.sh
#
# The seeds in this file are for the example only. Use long random seeds in
# production.
set -eu

ADDR=${TASKMAN_EXAMPLE_ADDR:-127.0.0.1:18080}
WORK=$(mktemp -d)
SERVER_PID=
AGENT_PID=

cleanup() {
	# The agent stops first, so that it can send its last status.
	[ -n "$AGENT_PID" ] && kill "$AGENT_PID" 2>/dev/null
	[ -n "$SERVER_PID" ] && kill "$SERVER_PID" 2>/dev/null
	wait 2>/dev/null
	rm -rf "$WORK"
}
trap cleanup EXIT

# The script calls the program by its path, not through a shell function. A
# shell function with "&" starts a subshell, and "$!" is then the subshell.
TASKMAN="$WORK/taskman"
go build -o "$TASKMAN" ./cmd/taskman

# The server commands and the registry commands read these variables.
export TASKMAN_SERVER_PUBLIC_URL="http://$ADDR"
export TASKMAN_SERVER_DB="$WORK/taskman.db"
export TASKMAN_AGENT_SEED="example-agent-seed"

echo "==> 1. Start the server"
TASKMAN_AUTH_SEED="example-server-seed" \
	"$TASKMAN" server run --listen "$ADDR" 2>"$WORK/server.log" &
SERVER_PID=$!

echo "==> 2. Register the agent"
AGENT_KEY=$("$TASKMAN" agent pubkey)
"$TASKMAN" server registry new-agent --pubkey "$AGENT_KEY" --name example

echo "==> 3. Start the agent"
"$TASKMAN" agent run --server-url "http://$ADDR" --poll-interval 1s 2>"$WORK/agent.log" &
AGENT_PID=$!

echo "==> 4. Add a task for the agent"
"$TASKMAN" server registry new-task --agent "$AGENT_KEY" <<'JSON'
{
  "id": "hello-1",
  "driver": "raw_exec",
  "arguments": ["sh", "-c", "echo hello from $GREETING; cat"],
  "input": "this text goes to stdin\n",
  "env": {"GREETING": "taskman"}
}
JSON

echo "==> 5. Wait for the agent to run the task"
if ! "$TASKMAN" server registry show-task --id hello-1 --wait 30s; then
	echo "==> The task did not complete. Server log:" >&2
	cat "$WORK/server.log" >&2
	echo "==> Agent log:" >&2
	cat "$WORK/agent.log" >&2
	exit 1
fi

echo "==> Agent log"
cat "$WORK/agent.log"
