#!/bin/sh
# Runs every fuzz test for a while: sh scripts/fuzz.sh 1m
set -eu
cd "$(dirname "$0")/.."
time=${1:-1m}
grep -rn '^func Fuzz' --include='*_test.go' internal | sed 's/^\([^:]*\)\/[^/:]*:[0-9]*:func \(Fuzz[A-Za-z0-9]*\).*/\1 \2/' | while read -r dir name; do
	echo "== $dir $name"
	go test "./$dir" -run '^$' -fuzz "^$name\$" -fuzztime "$time" </dev/null
done
