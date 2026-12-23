#!/bin/sh
# Installed by `devops-audit guard install`; removed by `devops-audit guard uninstall`.
# One file serves every hook: git calls it by the hook's name.
#
# Only an exit status of 3 from the checker stops git. If the checker cannot run, git
# continues with a warning, so a broken install never locks anyone out of their work.
hook=${0##*/}
python=@PYTHON@
entry=@ENTRY@

check() {
    [ "$DEVOPS_AUDIT_GUARD" = off ] && return 0
    # -E -s with a script path: Python imports only from the tool's own folder, never from
    # the current one, which is the untrusted repository.
    "$python" -E -s "$entry" guard hook "$hook" "$@"
    status=$?
    case $status in
        0 | 3) return $status ;;
    esac
    echo "devops-audit guard: could not run (status $status). This was NOT CHECKED." >&2
    return 0
}

# Hooks that receive data on standard input: keep it, both the check and the
# repository's own hook need it.
input=
case $hook in
    reference-transaction | pre-push) input=$(cat) ;;
esac

case $hook in
    reference-transaction)
        # Git asks before it records what was downloaded, and no file exists yet.
        # Commits, rebases and other local updates never touch refs/remotes.
        if [ "$1" = prepared ]; then
            case $input in
                *" refs/remotes/"*) printf '%s\n' "$input" | check "$@" || exit 1 ;;
            esac
        fi
        ;;
    pre-push) printf '%s\n' "$input" | check "$@" || exit 1 ;;
    # Too late to stop these: the files are written. They can still warn.
    post-checkout) [ "$3" = 1 ] && [ "$1" != "$2" ] && check "$@" </dev/null ;;
    post-merge) check "$@" </dev/null ;;
esac

# core.hooksPath hides the repository's own hooks, so run them from here.
own=$(git rev-parse --git-common-dir 2>/dev/null)/hooks/$hook
[ -x "$own" ] || exit 0
case $hook in
    reference-transaction | pre-push) printf '%s\n' "$input" | "$own" "$@" ;;
    *) exec "$own" "$@" ;;
esac
