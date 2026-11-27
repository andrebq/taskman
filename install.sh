#!/bin/sh
# Installs taskman from the GitHub releases, and checks the SHA-256 checksum
# of the binary before it installs it.
#
#   curl -fsSL https://github.com/andrebq/taskman/releases/latest/download/install.sh | sh
#
# Environment variables:
#   TASKMAN_VERSION  release tag, for example v0.1.0 (default: the latest release)
#   TASKMAN_BIN_DIR  install directory (default: /usr/local/bin)
set -eu

repo="andrebq/taskman"
version="${TASKMAN_VERSION:-latest}"
bin_dir="${TASKMAN_BIN_DIR:-/usr/local/bin}"

fail() {
	echo "taskman install: $*" >&2
	exit 1
}

os=$(uname -s)
[ "$os" = "Linux" ] || fail "the releases have Linux binaries only, this host is $os"
case $(uname -m) in
x86_64 | amd64) arch=amd64 ;;
aarch64 | arm64) arch=arm64 ;;
*) fail "the releases have amd64 and arm64 binaries only, this host is $(uname -m)" ;;
esac

if [ "$version" = "latest" ]; then
	base="https://github.com/$repo/releases/latest/download"
else
	base="https://github.com/$repo/releases/download/$version"
fi

download() {
	if command -v curl >/dev/null 2>&1; then
		curl -fsSL -o "$2" "$1"
	elif command -v wget >/dev/null 2>&1; then
		wget -q -O "$2" "$1"
	else
		fail "install curl or wget"
	fi
}

asset="taskman-linux-$arch"
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

echo "Downloading $asset ($version)"
download "$base/$asset" "$tmp/$asset" || fail "cannot download $base/$asset"
download "$base/checksums.txt" "$tmp/checksums.txt" || fail "cannot download $base/checksums.txt"

line=$(grep "  $asset\$" "$tmp/checksums.txt") || fail "checksums.txt has no line for $asset"
(cd "$tmp" && echo "$line" | sha256sum -c -) >/dev/null || fail "checksum of $asset is not correct"

sudo=""
if [ "$(id -u)" != "0" ]; then
	if [ ! -d "$bin_dir" ] || [ ! -w "$bin_dir" ]; then
		command -v sudo >/dev/null 2>&1 || fail "$bin_dir is not writable, run as root or set TASKMAN_BIN_DIR"
		sudo="sudo"
	fi
fi
$sudo install -d "$bin_dir"
$sudo install -m 0755 "$tmp/$asset" "$bin_dir/taskman"

echo "Installed $("$bin_dir/taskman" --version) to $bin_dir/taskman"
echo
echo "Next steps:"
echo "  taskman helpers server install-systemd --help"
echo "  taskman helpers agent install-systemd --help"
echo "  on Bazzite Linux, install-agent-bazzite.sh installs and starts the agent"
