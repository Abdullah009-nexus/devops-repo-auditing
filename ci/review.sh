#!/usr/bin/env bash
# The review action: one comment per pull request, updated on every push to it.
set -euo pipefail
here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
source "$here/fetch.sh"
if [ -z "$BASE" ]; then
  echo "::error::This action compares a pull request with its base; run it on pull_request."
  exit 1
fi

report="$RUNNER_TEMP/devops-audit"
audit() {
  python3 -E -s "$here/../agent.py" scan "$store" --branch "$HEAD_COMMIT" --changed-from "$BASE" "$@"
}
audit --format json --output "$report.json"
audit --format comment --output "$report.md"
new=$(python3 -c 'import json, sys; print(sum(v["status"] == "verified" for v in json.load(open(sys.argv[1]))["violations"]))' "$report.json")
echo "New problems: $new"
cat "$report.md" >> "${GITHUB_STEP_SUMMARY:-/dev/null}"

export GH_TOKEN=$TOKEN
comments="repos/$REPOSITORY/issues/$PULL_REQUEST/comments"
# Only a comment by our own author counts: anyone can write the marker into theirs.
earlier=$(AUTHOR=$AUTHOR gh api --paginate "$comments" --jq \
  '.[] | select(.user.login == env.AUTHOR and (.body | startswith("<!-- devops-audit -->"))) | .id' | head -n 1)
if [ -n "$earlier" ]; then
  send=(--method PATCH "repos/$REPOSITORY/issues/comments/$earlier")
elif [ "$new" -gt 0 ]; then
  send=("$comments")
else
  exit 0
fi
if ! gh api "${send[@]}" --field body=@"$report.md" --silent; then
  # A pull request from a fork gets a read-only token.
  echo "::notice::The comment could not be written; the report is in the job summary."
fi
