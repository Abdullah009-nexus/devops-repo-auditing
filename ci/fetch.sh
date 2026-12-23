# Sourced by the actions. Fetches the change and what it is compared with as git objects
# into $store; no file of the repository is written out. Sets $store and $BASE.
# Needs EVENT, BASE, HEAD_COMMIT, REPOSITORY_URL and TOKEN.
if [ "$EVENT" = pull_request_target ]; then
  echo "::error::Use the pull_request event: under pull_request_target the change itself would not be checked."
  exit 1
fi
store="$RUNNER_TEMP/malware-guard.git"
rm -rf "$store"
git init --quiet --bare "$store"
commits=("$HEAD_COMMIT")
# All zeros when a branch is new: then everything in it counts as added.
if [ -n "${BASE//0/}" ]; then commits+=("$BASE"); else BASE=; fi
# Through the environment, so the token is not visible in the process list.
export GIT_CONFIG_COUNT=1
export GIT_CONFIG_KEY_0="http.$REPOSITORY_URL.extraheader"
GIT_CONFIG_VALUE_0="Authorization: Basic $(printf 'x-access-token:%s' "$TOKEN" | base64 | tr -d '\n')"
export GIT_CONFIG_VALUE_0
git --git-dir="$store" fetch --quiet --no-tags --depth 1 "$REPOSITORY_URL" "${commits[@]}"
unset GIT_CONFIG_COUNT GIT_CONFIG_KEY_0 GIT_CONFIG_VALUE_0
