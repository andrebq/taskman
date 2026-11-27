#!/bin/sh
# Installs the taskman agent as a systemd service on Bazzite Linux
# (https://bazzite.gg), and gives the taskman user full root rights through
# sudo, without a password.
#
#   curl -fsSL -o install-agent-bazzite.sh https://github.com/andrebq/taskman/releases/latest/download/install-agent-bazzite.sh
#   sudo sh install-agent-bazzite.sh
#
# Bazzite is an immutable distribution: /usr is read-only. The script writes
# only to paths that Bazzite keeps writable and that stay after an update:
# /usr/local/bin (which is /var/usrlocal/bin), /etc/systemd/system,
# /etc/taskman and /etc/sudoers.d. It does not use rpm-ostree and does not
# need a reboot. Bazzite runs SELinux in enforcing mode, so the script also
# restores the SELinux label of the binary.
#
# The script has nothing that only Bazzite has, so it also works on other
# Linux distributions with systemd and sudo. For a plain install of the
# binary, use install.sh.
#
# The script does these steps:
#   1. Downloads the taskman binary and checks its checksum (with install.sh).
#   2. Creates the taskman user.
#   3. Writes the systemd unit and the environment file (with a new seed).
#   4. Writes the sudoers rule.
#   5. Starts the agent now and at each boot.
#   6. Prints the public key of the agent and the command that registers it.
#
# You can run it more than once. It keeps the environment file, so the agent
# keeps its key.
#
# Security: a person who can add tasks on the server can run each command as
# root on this host.
#
# Environment variables:
#   TASKMAN_VERSION     release tag, for example v0.1.0 (default: the latest release)
#   TASKMAN_SERVER_URL  base URL of the taskman server (required)
set -eu

version="${TASKMAN_VERSION:-latest}"
server_url="${TASKMAN_SERVER_URL:-}"
user="taskman"
unit="taskman-agent"
bin="/usr/local/bin/taskman"
rule="/etc/sudoers.d/$user"

fail() {
	echo "taskman install-agent-bazzite: $*" >&2
	exit 1
}

[ "$(id -u)" = "0" ] || fail "run this script as root: sudo sh $0"
[ -n "$server_url" ] || fail "set TASKMAN_SERVER_URL, for example: sudo TASKMAN_SERVER_URL=https://taskman.example.com sh $0"
command -v curl >/dev/null 2>&1 || fail "install curl"
command -v systemctl >/dev/null 2>&1 || fail "this host does not use systemd"

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

echo "==> 1. Install taskman $version"
# The script goes to a file first. A download that fails must stop this
# script, and a pipe to sh hides that failure.
if [ "$version" = "latest" ]; then
	base="https://github.com/andrebq/taskman/releases/latest/download"
else
	base="https://github.com/andrebq/taskman/releases/download/$version"
fi
curl -fsSL -o "$tmp/install.sh" "$base/install.sh" ||
	fail "cannot download $base/install.sh"
TASKMAN_VERSION="$version" TASKMAN_BIN_DIR="$(dirname "$bin")" sh "$tmp/install.sh" >/dev/null
# On a host with SELinux, the binary needs the label of its directory.
if command -v restorecon >/dev/null 2>&1; then
	restorecon "$bin" || true
fi
"$bin" --version

echo "==> 2. Create the user $user"
if id "$user" >/dev/null 2>&1; then
	echo "The user exists."
else
	useradd --system --no-create-home --shell /usr/sbin/nologin "$user"
fi

echo "==> 3. Write the systemd unit"
# --force replaces the unit file only. The command never replaces the
# environment file, so the seed of the agent stays the same.
"$bin" helpers agent install-systemd \
	--name "$unit" --user "$user" --server-url "$server_url" --force >/dev/null
echo "Unit:        /etc/systemd/system/$unit.service"
echo "Environment: /etc/taskman/$unit.env"

echo "==> 4. Give $user root rights through sudo"
# Check the rule before it goes to /etc/sudoers.d. A sudoers file with a
# syntax error can stop sudo for all users.
echo "$user ALL=(ALL:ALL) NOPASSWD: ALL" >"$tmp/sudoers"
visudo -cf "$tmp/sudoers" >/dev/null || fail "the sudoers rule is not valid, no rule was written"
install -o root -g root -m 0440 "$tmp/sudoers" "$rule"
[ "$(runuser -u "$user" -- sudo -n id -u)" = "0" ] || fail "$user cannot use sudo"
echo "Rule: $rule"

echo "==> 5. Start the agent"
systemctl daemon-reload
systemctl enable "$unit.service" >/dev/null 2>&1
systemctl restart "$unit.service"

echo "==> 6. Public key of the agent"
# The agent logs its public key when it starts. The key derivation takes a
# moment, so try for 30 seconds.
key=""
n=0
while [ -z "$key" ] && [ "$n" -lt 30 ]; do
	sleep 1
	n=$((n + 1))
	key=$(journalctl -u "$unit.service" -o cat --no-pager 2>/dev/null |
		grep -o 'publicKey=[^ ]*' | tail -n 1 | cut -d= -f2) || key=""
done
if [ -z "$key" ]; then
	systemctl --no-pager status "$unit.service" || true
	fail "the agent did not log its public key, see: journalctl -u $unit.service"
fi

cat <<MSG
$key

The agent runs. Register it on the server host, if it is not registered:

  taskman server registry new-agent \\
    --db <path of the server database> \\
    --public-url $server_url \\
    --pubkey $key \\
    --name $(hostname)

A task gets root rights when it puts "sudo -n" before its command:

  {"driver":"raw_exec","arguments":["sudo","-n","systemctl","reboot"]}

Logs:  journalctl -u $unit.service -f
MSG
