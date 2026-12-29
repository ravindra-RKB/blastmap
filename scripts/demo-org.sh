#!/bin/sh
# Creates the demo repositories in a real GitHub organization that you own, so
# that BlastMap can be tried with the real API.
#
#   sh scripts/demo-org.sh <org>          shows what it would do
#   sh scripts/demo-org.sh <org> --yes    does it
#
# It needs git, Go and the GitHub CLI (https://cli.github.com), signed in as an
# owner of the organization.
#
# - It only creates private repositories named blastmap-demo-*. A repository
#   that exists already is left alone. It never deletes anything.
# - GitHub Actions is turned off in each repository before the first push. The
#   workflows are unsafe on purpose and must never run.
# - The secrets have no real values.
set -eu

org=${1:-}
case $org in '' | -* | *[!A-Za-z0-9-]*) sed -n '2,17s/^# \{0,1\}//p' "$0"; exit 2 ;; esac
yes=${2:-}
case $yes in '' | --yes) ;; *) echo "unknown option $yes" >&2; exit 2 ;; esac
action=${DEMO_ACTION:-softprops/action-gh-release@v2} # any third-party action that is used by tag
prefix=blastmap-demo-
cd "$(dirname "$0")/.."

say() { printf '\n== %s\n' "$*"; }
run() {
	printf '  $ %s\n' "$*"
	[ -z "$yes" ] || "$@"
}
# Some plans do not have every feature, for example environments in private
# repositories. BlastMap also works without them.
try() { run "$@" || echo "  (did not work, continuing without it)"; }

if [ -n "$yes" ]; then
	gh auth status >/dev/null || { echo "Sign in first: gh auth login" >&2; exit 1; }
	role=$(gh api "user/memberships/orgs/$org" --jq .role) || { echo "You are not a member of $org." >&2; exit 1; }
	[ "$role" = admin ] || { echo "You are not an owner of $org." >&2; exit 1; }
else
	echo "Only showing the commands. Add --yes to run them."
fi

dir=$(mktemp -d)
trap 'rm -rf "$dir"' EXIT
go run ./cmd/fakegithub -export "$dir"
lower=$(printf %s "$org" | tr '[:upper:]' '[:lower:]')
find "$dir" -type f | while read -r f; do
	sed "s|cool-actions/publish-helper@v3|$action|g; s|acme/actions/|$org/${prefix}actions/|g; s|@acme/|@$lower/|g" "$f" >"$f.new"
	mv "$f.new" "$f"
done

for r in actions sdk web infra docs; do
	repo=$org/$prefix$r
	say "$repo"
	if [ -n "$yes" ] && gh repo view "$repo" >/dev/null 2>&1; then
		echo "  exists already, not touched"
		continue
	fi
	run gh repo create "$repo" --private --description "BlastMap demo, unsafe on purpose, Actions is off"
	run gh api -X PUT "repos/$repo/actions/permissions" -F enabled=false --silent
	git -C "$dir/$r" init -q -b main
	git -C "$dir/$r" config core.autocrlf false
	git -C "$dir/$r" add -A
	git -C "$dir/$r" -c user.name="BlastMap demo" -c user.email=demo@example.invalid commit -q -m "Add demo files"
	[ "$r" != actions ] || git -C "$dir/$r" tag v1
	run git -C "$dir/$r" -c credential.helper= -c "credential.helper=!gh auth git-credential" push -q "https://github.com/$repo.git" main --tags
	case $r in
	sdk) run gh secret set NPM_TOKEN --repo "$repo" --body not-a-real-secret ;;
	infra) run gh secret set DEPLOY_KEY --repo "$repo" --body not-a-real-secret ;;
	docs) run gh secret set SLACK_TOKEN --repo "$repo" --body not-a-real-secret ;;
	web)
		try gh api -X PUT "repos/$repo/environments/production" --silent
		try gh secret set CLOUD_KEY --repo "$repo" --env production --body not-a-real-secret
		;;
	esac
done

say "Done"
echo "Install the BlastMap app on $org for these repositories. To remove the demo, delete the repositories"
echo "$org/$prefix* on GitHub."
