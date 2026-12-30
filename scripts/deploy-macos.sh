#!/bin/sh
# Install postdoc as a macOS launchd daemon — `worker` or `serve`.
#
#   scripts/deploy-macos.sh worker https://hopper.example [build-binary]
#   scripts/deploy-macos.sh serve  [https://hopper.example] [build-binary]
#
# Same contract as the systemd and rc.d paths: the binary owns its defaults and
# this passes the hopper URL and installs the separate API and hopper
# credentials. What differs is the supervision: a LaunchDaemon in
# /Library/LaunchDaemons that drops to a hidden `_postdoc` account. macOS has
# no cgroups, so there is no memory ceiling beyond postdoc's own throttle.
#
# Environment (all optional):
#   NICE        scheduling priority     (default -20)
#   LLM         SCAN_LLM: `local`, `openrouter`, or a base URL
#   LLM_MODEL   SCAN_LLM_MODEL; unset lets postdoc pick
#   HOPPER_TOKEN_FILE  hopper bearer token (default ~/.tok/hopper; TOKEN_FILE is a legacy alias)
#   SCAN_TOKEN_FILE   API bearer token for Beamline (default ~/.tok/scan)
#   LLM_TOKEN_FILE    LLM endpoint bearer token (default ~/.tok/llm)
#   RULES_TOKEN_FILE  zero-day rule feed token (default ~/.tok/rules)
#   FEED         `oss` runs the open-source feed, needing no rules token
#   TRAITS_DIR   CLEAVE_TRAITS_DIR: a local rules tree, in place of a feed
#   HOPPER_REPLICA  a server's `--hopper-replica`: replicas reads fall back to

set -eu
# dscl and launchctl live in sbin, which a deploying user's PATH may omit, as
# a rollout's non-login ssh session omits Homebrew.
PATH="/usr/sbin:/sbin:$PATH:/opt/homebrew/bin:/usr/local/bin"
export PATH

MODE="${1:-}"
BUILD_BIN="${3:-target/release/postdoc}"
case "$MODE" in
    worker)
        URL="${2:-}"
        [ -n "$URL" ] || { echo "error: worker needs a hopper URL" >&2; exit 1; }
        SERVICE_NAME=postdoc-worker
        ;;
    serve)
        URL="${2:-}"
        SERVICE_NAME=postdoc
        ;;
    *)
        echo "usage: $0 worker <hopper-url> [build-binary] | serve [hopper-url] [build-binary]" >&2
        exit 1
        ;;
esac

# Leading underscore: the macOS convention for daemon accounts.
SERVICE_USER=_postdoc
BINARY=postdoc
STATE_HOME=/var/db/atomdrift/postdoc
LABEL=dev.atomdrift.${SERVICE_NAME}
PLIST=/Library/LaunchDaemons/${LABEL}.plist
LOGFILE=/var/log/${SERVICE_NAME}.log
LLM="${LLM:-}"

die() { echo "error: $*" >&2; exit 1; }
log() { printf '==> %s\n' "$*"; }

[ "$(uname -s)" = Darwin ] || die "this is the macOS path"
SUDO=""
if [ "$(id -u)" -ne 0 ]; then
    command -v sudo >/dev/null 2>&1 || die "need sudo for privileged steps"
    SUDO=sudo
fi

[ -x "$BUILD_BIN" ] || die "$BUILD_BIN is missing or not executable"

ROOT_GROUP=wheel
CONFIG_DIR=/usr/local/etc/postdoc
account_home=$(dscl . -read "/Users/$SERVICE_USER" NFSHomeDirectory 2>/dev/null | awk '{print $2}' || true)
[ -z "$account_home" ] || STATE_HOME=$account_home
BIN_PATH=$STATE_HOME/bin/$BINARY
. "$(dirname "$0")/deploy-common.sh"
SERVICE_CONFIG_HOME="$STATE_HOME/Library/Application Support"
# Homebrew's prefix is /opt/homebrew on Apple silicon, outside the default
# PATH; the service finds the runtime tools and scanners there.
BREW_PREFIX=$(brew --prefix 2>/dev/null || true)
[ -z "$BREW_PREFIX" ] || SERVICE_PATH="$BREW_PREFIX/bin:$BREW_PREFIX/sbin:$SERVICE_PATH"
prepare_credentials
ensure_runtime_tools Darwin
command -v python3 >/dev/null 2>&1 || die "python3 is required (xcode-select --install provides it)"
prepare_arguments

# --- Service account and state ----------------------------------------------

# The first free id in launchd's daemon range shared by users and groups, so
# the account and its group can share one number.
free_id() {
    candidate=400
    while dscl . -list /Users UniqueID | awk '{print $2}' | grep -qx "$candidate" ||
          dscl . -list /Groups PrimaryGroupID | awk '{print $2}' | grep -qx "$candidate"; do
        candidate=$((candidate + 1))
        [ "$candidate" -lt 500 ] || die "no free system UID/GID between 400 and 499"
    done
    printf '%s\n' "$candidate"
}

if ! dscl . -read "/Groups/$SERVICE_USER" >/dev/null 2>&1; then
    gid=$(free_id)
    log "Creating service group '$SERVICE_USER' (gid $gid)"
    $SUDO dscl . -create "/Groups/$SERVICE_USER"
    $SUDO dscl . -create "/Groups/$SERVICE_USER" PrimaryGroupID "$gid"
    $SUDO dscl . -create "/Groups/$SERVICE_USER" RealName "Atomdrift postdoc"
    $SUDO dscl . -create "/Groups/$SERVICE_USER" Password '*'
fi
if ! dscl . -read "/Users/$SERVICE_USER" >/dev/null 2>&1; then
    gid=$(dscl . -read "/Groups/$SERVICE_USER" PrimaryGroupID | awk '{print $2}')
    uid=$(free_id)
    log "Creating service user '$SERVICE_USER' (uid $uid)"
    $SUDO dscl . -create "/Users/$SERVICE_USER"
    $SUDO dscl . -create "/Users/$SERVICE_USER" UniqueID "$uid"
    $SUDO dscl . -create "/Users/$SERVICE_USER" PrimaryGroupID "$gid"
    $SUDO dscl . -create "/Users/$SERVICE_USER" RealName "Atomdrift postdoc"
    $SUDO dscl . -create "/Users/$SERVICE_USER" NFSHomeDirectory "$STATE_HOME"
    $SUDO dscl . -create "/Users/$SERVICE_USER" UserShell /usr/bin/false
    $SUDO dscl . -create "/Users/$SERVICE_USER" Password '*'
    $SUDO dscl . -create "/Users/$SERVICE_USER" IsHidden 1
fi
$SUDO install -d -m0750 -o "$SERVICE_USER" -g "$SERVICE_USER" "$STATE_HOME"
refuse_symlinks
$SUDO install -d -m0700 -o "$SERVICE_USER" -g "$SERVICE_USER" "$STATE_HOME/.tok" "$STATE_HOME/tmp" "$STATE_HOME/Library"

# The scanners postdoc checks at startup, installed and running before it is.
# Homebrew refuses root, so they install as the deploying user; keep out of a
# subshell so DEPLOY_CHANGED propagates if scanner setup updates group membership.
saved_sudo=$SUDO
SUDO=""
SCANNER_PREFIX=${BREW_PREFIX:-/usr/local}
ensure_scanners Darwin "$SERVICE_USER"
SUDO=$saved_sudo
install_credentials
install_binary

# --- LaunchDaemon ------------------------------------------------------------

TMP_PLIST=$DEPLOY_TMP/postdoc.plist
python3 "$DEPLOY_DIR/deploy-config.py" plist "$LABEL" "$MODE" "$URL" "$STATE_HOME" "$BIN_PATH" \
    "$SERVICE_USER" "$SERVICE_PATH" "$LOGFILE" > "$TMP_PLIST" || die "invalid deployment arguments"
plutil -lint "$TMP_PLIST" >/dev/null || die "generated launchd job is invalid"
install_changed "$TMP_PLIST" "$PLIST" 0644 root wheel
# Readable by the admin group, so an operator can follow it without sudo.
$SUDO touch "$LOGFILE"
$SUDO chown "$SERVICE_USER:admin" "$LOGFILE"
$SUDO chmod 0640 "$LOGFILE"
save_configuration

job_info() { $SUDO launchctl print "system/$LABEL" 2>/dev/null; }
# The job's own state is indented once; its endpoints' states, deeper.
job_running() { job_info | grep -qx '[[:blank:]]state = running'; }
job_runs() { job_info | awk '$1 == "runs" && $2 == "=" {print $3; exit}'; }
fail() {
    $SUDO tail -n 40 "$LOGFILE" >&2 || true
    die "$*"
}

if [ "$DEPLOY_CHANGED" -eq 1 ] && job_info >/dev/null; then
    log "Stopping $LABEL"
    # bootout returns before launchd has released the label; bootstrapping
    # into that window fails with "Input/output error".
    $SUDO launchctl bootout "system/$LABEL" 2>/dev/null || true
    waited=0
    while job_info >/dev/null; do
        [ "$waited" -lt 60 ] || die "$LABEL did not stop"
        sleep 1
        waited=$((waited + 1))
    done
elif [ "$DEPLOY_CHANGED" -eq 0 ]; then
    log "No changes; leaving service running"
fi
# A job disabled with `launchctl disable` refuses to bootstrap.
$SUDO launchctl enable "system/$LABEL"
if ! job_info >/dev/null; then
    $SUDO launchctl bootstrap system "$PLIST" || fail "could not load $PLIST"
elif ! job_running; then
    $SUDO launchctl kickstart "system/$LABEL" || fail "could not start $LABEL"
fi

waited=0
until job_running; do
    [ "$waited" -lt 10 ] || fail "$LABEL failed to start"
    sleep 1
    waited=$((waited + 1))
done
# KeepAlive restarts a process that exits at once, so `running` alone cannot
# catch an unusable LLM chain; a rising run count can. This is a startup
# grace period, not a claim that a job has completed.
if [ "$MODE" = worker ]; then
    runs=$(job_runs)
    sleep 5
    job_running && [ "$(job_runs)" = "$runs" ] || fail "$LABEL exited during startup"
fi
wait_ready
log "$LABEL is running (logs: $LOGFILE)"
