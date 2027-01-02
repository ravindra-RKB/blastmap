#!/usr/bin/env bash
# Runs "blastmap scan" for action.yml. The checked out files can come from a
# stranger's fork: they are read and never run, and no token is used.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)

version=0.1.0
# SHA-256 of each archive of that release. Whoever pins the commit of this
# action also pins the program that it downloads.
sums='
76c6f649f9897ad7636f4feeb12ab39cff7e5275825791f0b76a9503aff9c9a2 linux_amd64.tar.gz
5259e5c42240e71367fc941fb528aa9dbedb8eb2cd1d909002fb4f9222e1d816 linux_arm64.tar.gz
31175095fef3cdf234b9e28f61b3de38284e887d3237c301f05d38d12a93bb5c darwin_amd64.tar.gz
80b3e9ccda3c7ef4bbd327f8e82178300d05fd578adff78014ae72150febe09a darwin_arm64.tar.gz
28aea530d72d932855a1b6d040334f1e280ca1ee70d65b3b2274b4fa52b679d8 windows_amd64.zip
2a83b89329497d1f6fd9028fa2992259eb8695cda8a26359d298e891ee5065bb windows_arm64.zip
'

fail() { echo "::error title=BlastMap::$1"; exit 2; }

# In this event the workflow has secrets and a token with more rights.
case ${GITHUB_EVENT_NAME:-} in
pull_request_target) fail "Use the pull_request event. pull_request_target gives a fork's pull request access to secrets." ;;
esac
case ${INPUT_FAIL_ON:=high} in
critical | high | medium | low | note | never) ;;
*) fail "fail-on must be critical, high, medium, low, note or never" ;;
esac

# The folder must be a real one inside the workspace. A pull request can turn a
# folder into a link.
root=$(cd "$GITHUB_WORKSPACE" && pwd -P)
cd "$root"
[ -d "./${INPUT_PATH:=.}" ] || fail "path is not a folder in the workspace"
cd "./$INPUT_PATH"
[ "$(pwd -L)" = "$(pwd -P)" ] || fail "path must not go through a link"
case "$(pwd -P)/" in
"$root"/*) ;;
*) fail "path must be inside the workspace" ;;
esac

case ${RUNNER_OS:-} in
Linux) os=linux ext=tar.gz ;;
macOS) os=darwin ext=tar.gz ;;
Windows) os=windows ext=zip ;;
*) fail "this system is not supported" ;;
esac
case ${RUNNER_ARCH:-} in
X64) arch=amd64 ;;
ARM64) arch=arm64 ;;
*) fail "this processor is not supported" ;;
esac

tmp=$(mktemp -d "${RUNNER_TEMP//\\//}/blastmap.XXXXXX")
file=${os}_$arch.$ext
curl -fsSL --proto '=https' --tlsv1.2 --retry 3 --max-time 120 -o "$tmp/$file" \
	"https://github.com/ravindra-RKB/blastmap/releases/download/v$version/blastmap_${version}_$file" ||
	fail "the download failed"
want=$(awk -v f="$file" '$2 == f { print $1 }' <<<"$sums")
got=$( (sha256sum 2>/dev/null || shasum -a 256) <"$tmp/$file" | cut -d' ' -f1)
if [ -z "$want" ] || [ "$got" != "$want" ]; then
	rm -f "$tmp/$file"
	fail "the checksum of the download is wrong, so it was not run"
fi
bin=$tmp/blastmap
if [ "$ext" = zip ]; then
	bin=$bin.exe
	# The Windows runners have no unzip in bash. The tar of Windows reads zip.
	"$(cygpath -u "$SYSTEMROOT")/System32/tar.exe" -xf "$tmp/$file" -C "$tmp" blastmap.exe || fail "the download could not be unpacked"
else
	tar -xzf "$tmp/$file" -C "$tmp" blastmap || fail "the download could not be unpacked"
fi

# A pull request must not be able to accept its own findings, so the ignore
# file comes from the base branch. HEAD^1 is the base only when HEAD is the
# merge commit that GitHub made.
ignore=.blastmap.yml
restore() {
	rm -rf "./$ignore"
	if [ -e "$tmp/saved" ] || [ -L "$tmp/saved" ]; then mv "$tmp/saved" "./$ignore"; fi
}
# safe.bareRepository: a folder of the pull request can look like a git
# repository with its own settings, and git would run programs named there.
repo() { git -c safe.bareRepository=explicit -c core.fsmonitor=false "$@" 2>/dev/null; }
if [ "${GITHUB_EVENT_NAME:-}" = pull_request ]; then
	if [ -e "$ignore" ] || [ -L "$ignore" ]; then mv "$ignore" "$tmp/saved"; fi
	trap restore EXIT
	if [ "$(repo rev-parse HEAD)" = "$GITHUB_SHA" ] && repo rev-parse -q --verify 'HEAD^2' >/dev/null; then
		at="HEAD^1:$(repo rev-parse --show-prefix)$ignore"
		if repo cat-file -e "$at"; then repo cat-file blob "$at" >"$ignore"; fi
	elif [ -e "$tmp/saved" ] || [ -L "$tmp/saved" ]; then
		echo "::warning title=BlastMap::$ignore was not used, because the base branch is not there. Set fetch-depth: 2 in actions/checkout."
	fi
fi

scan() { env -u GITHUB_TOKEN -u GH_TOKEN "$bin" scan . --repo "$GITHUB_REPOSITORY" "$@"; }

# The output holds names from the pull request. Without this, a line of it
# could be read as a command for the runner.
stop=$(od -An -N16 -tx1 /dev/urandom | tr -d ' \n')
echo "::stop-commands::$stop"
code=0
scan --no-color --fail-on never || code=$?
echo "::$stop::"
[ "$code" = 0 ] || fail "the scan did not finish, see the log"

sarif=$tmp/blastmap.sarif
scan --format sarif --output "$sarif" --fail-on "$INPUT_FAIL_ON" || code=$?
[ -s "$sarif" ] || fail "the SARIF file was not written"
echo "sarif=$sarif" >>"$GITHUB_OUTPUT"

# The summary is an extra. Without it the result of the check stays the same.
summary() {
	command -v jq >/dev/null || return
	scan --format json --output "$tmp/report.json" --fail-on never || return
	jq -r --arg fail "$INPUT_FAIL_ON" -f "$here/action-summary.jq" "$tmp/report.json" >"$tmp/summary.md" || return
	cat "$tmp/summary.md" >>"$GITHUB_STEP_SUMMARY"
}
if [ -n "${GITHUB_STEP_SUMMARY:-}" ] && ! summary 2>/dev/null; then
	echo "::warning title=BlastMap::The job summary could not be written. It needs jq. The log of this step lists the findings."
fi

case $code in
0) echo "No open finding at or above the level \"$INPUT_FAIL_ON\"." ;;
1)
	echo "::error title=BlastMap::There are findings at or above the level \"$INPUT_FAIL_ON\". The log of this step lists them."
	exit 1
	;;
*) fail "the scan did not finish, see the log" ;;
esac
