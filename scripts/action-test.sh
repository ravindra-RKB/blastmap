#!/usr/bin/env bash
# Tests scripts/action.sh with made-up repositories. It downloads the release.
set -euo pipefail
script=$(cd "$(dirname "$0")" && pwd)/action.sh
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
export RUNNER_TEMP=$work/temp GITHUB_REPOSITORY=acme/shop GITHUB_OUTPUT=$work/output
mkdir "$RUNNER_TEMP"
if [ -z "${RUNNER_OS:-}" ]; then
	case $(uname -s) in Linux) RUNNER_OS=Linux ;; Darwin) RUNNER_OS=macOS ;; *) RUNNER_OS=Windows ;; esac
	case $(uname -m) in arm64 | aarch64) RUNNER_ARCH=ARM64 ;; *) RUNNER_ARCH=X64 ;; esac
	export RUNNER_OS RUNNER_ARCH
fi
# A curl that keeps the archive, so that it is downloaded only once.
mkdir "$work/bin"
cat >"$work/bin/curl" <<EOF
#!/bin/sh
[ -s "$work/archive" ] || "$(command -v curl)" "\$@" || exit
while [ "\$1" != -o ]; do shift; done
[ -s "$work/archive" ] || cp "\$2" "$work/archive"
cp "$work/archive" "\$2"
EOF
chmod +x "$work/bin/curl"
export PATH="$work/bin:$PATH"

git() { command git -c user.name=t -c user.email=t@example.com -c init.defaultBranch=main -c core.autocrlf=false "$@"; }

bad='on: pull_request_target
permissions: {contents: write}
jobs:
  a:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with: {ref: "${{ github.event.pull_request.head.sha }}"}
      - run: make
'
accept() { printf 'ignore:\n  - rule: untrusted-checkout\n    reason: accepted\n    expires: "%s"\n' "$(date -u +%Y)-12-31"; }

# make <name>: a repo whose base branch is clean.
make() {
	export GITHUB_WORKSPACE=$work/$1
	git init -q "$GITHUB_WORKSPACE"
	cd "$GITHUB_WORKSPACE"
	mkdir -p .github/workflows
	echo hello >README.md
	git add -A && git commit -qm base
}
# merge: commits the files as a pull request and checks out its merge commit.
merge() {
	git checkout -qb pr && git add -A && git commit -qm pr --allow-empty
	git checkout -q main && git merge -q --no-ff -m merge pr
}
# run <name> <exit code> <text in the output>
run() {
	local code=0
	: >"$GITHUB_OUTPUT"
	GITHUB_EVENT_NAME=${event:-pull_request} GITHUB_SHA=${sha:-$(git rev-parse HEAD)} bash "${with:-$script}" >"$work/log" 2>&1 || code=$?
	if [ "$code" != "$2" ] || ! grep -qF -- "$3" "$work/log"; then
		echo "FAIL $1: exit $code, want $2 and \"$3\""
		cat "$work/log"
		exit 1
	fi
	echo "ok   $1"
}

make clean
merge
run "clean pull request" 0 "No open finding"
grep -q '^sarif=' "$GITHUB_OUTPUT"

make bad
printf '%s' "$bad" >.github/workflows/bad.yml
merge
run "bad pull request" 1 "findings at or above"
grep -q '"results"' "$(sed -n 's/^sarif=//p' "$GITHUB_OUTPUT")"
INPUT_FAIL_ON=never run "fail-on never" 0 "No open finding"
INPUT_FAIL_ON=maybe run "wrong severity" 2 "fail-on must be"
INPUT_PATH=../clean run "path outside the workspace" 2 "inside the workspace"
event=pull_request_target run "pull_request_target" 2 "Use the pull_request event"
sed 's/^[0-9a-f]\{64\} /0000 /' "$script" >"$work/wrong.sh"
with=$work/wrong.sh run "wrong checksum" 2 "it was not run"
[ -z "$(find "$RUNNER_TEMP" -newer "$work/wrong.sh" -name 'blastmap*' -type f)" ] || { echo "FAIL: the wrong download was kept"; exit 1; }

make trick
printf '%s' "$bad" >.github/workflows/bad.yml
accept >.blastmap.yml
merge
run "pull request accepts its own finding" 1 "findings at or above"
[ -z "$(git status --porcelain)" ] || { echo "FAIL: the ignore file was not put back"; exit 1; }
# Without the merge commit HEAD^1 would be a commit of the pull request.
sha=0000 run "not the merge commit" 1 "was not used"
event=push run "push uses the file of the branch" 0 "No open finding"

make accepted
accept >.blastmap.yml
git add -A && git commit -qm accept
printf '%s' "$bad" >.github/workflows/bad.yml
merge
run "the base branch accepted it" 0 "No open finding"
echo "all passed"
