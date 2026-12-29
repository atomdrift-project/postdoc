#!/bin/sh
# Sourced by the Unix installers after MODE, URL, STATE_HOME and SUDO are set.

DEPLOY_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
# ClamAV is required on Unix deploys unless explicitly overridden.
SCANNERS=${SCANNERS:-clamav}
export SCANNERS
. "$DEPLOY_DIR/deploy-deps.sh"
. "$DEPLOY_DIR/deploy-scanners.sh"
DEPLOY_CHANGED=0
DEPLOY_TMP=$(mktemp -d)
TMP_BIN=""
cleanup() {
    rm -rf "$DEPLOY_TMP"
    [ -z "$TMP_BIN" ] || $SUDO rm -f "$TMP_BIN"
}
trap cleanup EXIT

# Where the service's rules token lives: dirs::config_dir() under its home,
# which cleave reads. deploy-macos.sh points it at ~/Library/Application Support.
SERVICE_CONFIG_HOME=$STATE_HOME/.config

# The service owns its home, and root creates and chowns directories in it,
# following symlinks: a compromised service that swapped one in would be handed
# the target. None of these is ever a symlink in an install of ours.
refuse_symlinks() {
    for state_dir in "$STATE_HOME/.tok" "$STATE_HOME/bin" "$STATE_HOME/tmp" "$STATE_HOME/Library" \
        "$SERVICE_CONFIG_HOME" "$SERVICE_CONFIG_HOME/atomdrift"; do
        if $SUDO test -L "$state_dir"; then
            die "$state_dir is a symlink, which this deploy never creates; check the host for tampering, then remove it"
        fi
    done
}

token_present() { [ -r "$1" ] && grep -q '[^[:space:]]' "$1"; }
check_token() {
    # A supplied blank credential is an error, never a request to remove auth.
    if [ -e "$1" ]; then
        token_present "$1" || die "credential $1 is empty, whitespace-only, or unreadable"
    elif [ "$3" = required ]; then
        $SUDO grep -q '[^[:space:]]' "$2" 2>/dev/null || die "no usable credential at $1 or $2"
    fi
}
install_changed() {
    if ! $SUDO cmp -s "$1" "$2"; then
        $SUDO install -m "$3" -o "$4" -g "$5" "$1" "$2"
        DEPLOY_CHANGED=1
    fi
}
install_token() {
    if token_present "$1"; then
        install_changed "$1" "$STATE_HOME/.tok/$2" 0600 "$SERVICE_USER" "$SERVICE_USER"
    fi
}

# Reuse the retired service's credentials only when neither the operator nor
# postdoc has one. Explicit source overrides and installed tokens take priority.
legacy_token_source() {
    if [ "$1" = "$HOME/.tok/$2" ] && [ ! -e "$1" ] &&
       ! $SUDO test -e "$STATE_HOME/.tok/$2"; then
        # macOS has no getent, and no Scan installs to migrate from.
        legacy_home=$(getent passwd scan 2>/dev/null | cut -d: -f6 || true)
        if [ -n "$legacy_home" ] && $SUDO test -f "$legacy_home/.tok/$2"; then
            (umask 077; $SUDO cat "$legacy_home/.tok/$2" > "$DEPLOY_TMP/legacy-$2") ||
                die "could not migrate Scan's $2 credential"
            printf '%s\n' "$DEPLOY_TMP/legacy-$2"
            return
        fi
    fi
    printf '%s\n' "$1"
}

prepare_credentials() {
    HOPPER_TOKEN_FILE=${HOPPER_TOKEN_FILE:-${TOKEN_FILE:-$HOME/.tok/hopper}}
    SCAN_TOKEN_FILE=${SCAN_TOKEN_FILE:-$HOME/.tok/scan}
    LLM_TOKEN_FILE=${LLM_TOKEN_FILE:-$HOME/.tok/llm}
    OPENROUTER_TOKEN_FILE=${OPENROUTER_TOKEN_FILE:-$HOME/.tok/openrouter}
    HOPPER_TOKEN_FILE=$(legacy_token_source "$HOPPER_TOKEN_FILE" hopper)
    if [ "$MODE" = serve ]; then
        SCAN_TOKEN_FILE=$(legacy_token_source "$SCAN_TOKEN_FILE" scan)
    fi
    LLM_TOKEN_FILE=$(legacy_token_source "$LLM_TOKEN_FILE" llm)
    OPENROUTER_TOKEN_FILE=$(legacy_token_source "$OPENROUTER_TOKEN_FILE" openrouter)
    requirement=optional
    if [ "$MODE" = worker ] || [ -n "$URL" ]; then requirement=required; fi
    check_token "$HOPPER_TOKEN_FILE" "$STATE_HOME/.tok/hopper" "$requirement"
    if [ "$MODE" = serve ]; then check_token "$SCAN_TOKEN_FILE" "$STATE_HOME/.tok/scan" required; fi
    or_count=0
    endpoint_count=0
    saved_ifs=$IFS
    IFS=,
    for endpoint in ${LLM:-}; do
        endpoint=$(printf '%s' "$endpoint" | tr -d '[:space:]')
        [ -n "$endpoint" ] || continue
        endpoint_count=$((endpoint_count + 1))
        case "$endpoint" in openrouter|https://openrouter.ai/*|http://openrouter.ai/*) or_count=$((or_count + 1));; esac
    done
    IFS=$saved_ifs
    if [ -n "${SCAN_LLM_KEY:-}" ]; then
        (umask 077; printf '%s\n' "$SCAN_LLM_KEY" > "$DEPLOY_TMP/llm-key")
        if [ "$or_count" -gt 0 ]; then OPENROUTER_TOKEN_FILE=$DEPLOY_TMP/llm-key
        else LLM_TOKEN_FILE=$DEPLOY_TMP/llm-key; fi
    fi
    check_token "$LLM_TOKEN_FILE" "$STATE_HOME/.tok/llm" optional
    requirement=optional
    if [ "$or_count" -gt 0 ] && [ "$or_count" -eq "$endpoint_count" ]; then requirement=required; fi
    check_token "$OPENROUTER_TOKEN_FILE" "$STATE_HOME/.tok/openrouter" "$requirement"
    # A mixed failover chain used to make both key files optional, even when
    # neither endpoint could authenticate. Require a key for at least one
    # configured endpoint before stopping or replacing any service.
    if [ "$endpoint_count" -gt 0 ]; then
        llm_key_available=0
        if [ "$endpoint_count" -gt "$or_count" ] &&
           { token_present "$LLM_TOKEN_FILE" || $SUDO grep -q '[^[:space:]]' "$STATE_HOME/.tok/llm" 2>/dev/null; }; then
            llm_key_available=1
        fi
        if [ "$or_count" -gt 0 ] &&
           { token_present "$OPENROUTER_TOKEN_FILE" || $SUDO grep -q '[^[:space:]]' "$STATE_HOME/.tok/openrouter" 2>/dev/null; }; then
            llm_key_available=1
        fi
        [ "$llm_key_available" -eq 1 ] ||
            die "no usable LLM credential for the configured endpoints; provide LLM_TOKEN_FILE, OPENROUTER_TOKEN_FILE, or SCAN_LLM_KEY (LLM= explicitly disables LLM analysis)"
    fi
    # The rules: a TRAITS_DIR tree, the open-source feed, or by default the
    # zero-day feed, whose token is required. An installed token serves when
    # the source is absent.
    RULES_TOKEN_FILE=${RULES_TOKEN_FILE:-$HOME/.tok/rules}
    RULES_INSTALLED=$SERVICE_CONFIG_HOME/atomdrift/isotope13-api.json
    if [ -n "${TRAITS_DIR:-}" ]; then
        [ -z "${FEED:-}" ] || die "set FEED or TRAITS_DIR, not both"
        case "$TRAITS_DIR" in /*) ;; *) die "TRAITS_DIR must be an absolute path" ;; esac
        [ -d "$TRAITS_DIR" ] || die "TRAITS_DIR $TRAITS_DIR is not a directory"
        return
    fi
    case "${FEED:-zero-day}" in
        oss) ;;
        zero-day)
            check_token "$RULES_TOKEN_FILE" "$RULES_INSTALLED" optional
            token_present "$RULES_TOKEN_FILE" || $SUDO grep -q '[^[:space:]]' "$RULES_INSTALLED" 2>/dev/null ||
                die "the zero-day feed needs a token in $RULES_TOKEN_FILE; FEED=oss or TRAITS_DIR runs without one"
            ;;
        *) die "FEED must be zero-day or oss" ;;
    esac
}
install_credentials() {
    # Again: installing the scanners can take minutes.
    refuse_symlinks
    install_token "$HOPPER_TOKEN_FILE" hopper
    if [ "$MODE" = serve ]; then install_token "$SCAN_TOKEN_FILE" scan; fi
    install_token "$LLM_TOKEN_FILE" llm
    install_token "$OPENROUTER_TOKEN_FILE" openrouter
    if [ -z "${TRAITS_DIR:-}" ] && [ "${FEED:-zero-day}" = zero-day ] && token_present "$RULES_TOKEN_FILE"; then
        # Rendered here, not passed on a command line: the token never reaches argv.
        (umask 077; python3 -c 'import json, sys
token = next(line.strip() for line in open(sys.argv[1]) if line.strip())
print(json.dumps({"token": token}))' "$RULES_TOKEN_FILE" > "$DEPLOY_TMP/isotope13-api.json") \
            || die "could not read $RULES_TOKEN_FILE"
        $SUDO install -d -m0700 -o "$SERVICE_USER" -g "$SERVICE_USER" "$SERVICE_CONFIG_HOME" "$SERVICE_CONFIG_HOME/atomdrift"
        install_changed "$DEPLOY_TMP/isotope13-api.json" "$RULES_INSTALLED" 0600 "$SERVICE_USER" "$SERVICE_USER"
    fi
}
prepare_arguments() {
    # Keep absent settings absent; only explicit deployment overrides become flags.
    EXEC_ARGS=$(python3 "$DEPLOY_DIR/deploy-config.py" args "$MODE" "$URL" "$STATE_HOME") || die "invalid deployment arguments"
}
install_binary() {
    $SUDO install -d -m0755 -o root -g "$ROOT_GROUP" "$STATE_HOME/bin"
    if ! $SUDO cmp -s "$BUILD_BIN" "$BIN_PATH"; then
        TMP_BIN=$($SUDO mktemp "$STATE_HOME/bin/.postdoc.XXXXXX")
        $SUDO install -m0755 -o root -g "$ROOT_GROUP" "$BUILD_BIN" "$TMP_BIN"
        $SUDO mv -f "$TMP_BIN" "$BIN_PATH"
        TMP_BIN=""
        DEPLOY_CHANGED=1
    fi

    # SELinux's default label for executables under /var/lib is var_lib_t,
    # which prevents systemd services from executing the binary (203/EXEC).
    # Persist the executable label and reapply it after every atomic install.
    if command -v getenforce >/dev/null 2>&1 && [ "$(getenforce)" != Disabled ]; then
        command -v semanage >/dev/null 2>&1 || die "semanage is required to label the service binary under SELinux"
        if ! $SUDO semanage fcontext -a -t bin_t "$BIN_PATH" 2>/dev/null; then
            $SUDO semanage fcontext -m -t bin_t "$BIN_PATH" || die "could not configure SELinux executable label for $BIN_PATH"
        fi
        $SUDO restorecon -F "$BIN_PATH" || die "could not apply SELinux executable label to $BIN_PATH"
    fi
}
save_configuration() {
    python3 "$DEPLOY_DIR/deploy-config.py" save "$MODE" "$URL" > "$DEPLOY_TMP/config.json"
    $SUDO install -d -m0755 -o root -g "$ROOT_GROUP" "$CONFIG_DIR"
    install_changed "$DEPLOY_TMP/config.json" "$CONFIG_DIR/$MODE.json" 0644 root "$ROOT_GROUP"
}
wait_ready() {
    if [ "$MODE" = serve ]; then
        expect_idle=0
        if [ -n "$URL" ] && [ "${IDLE:-1}" != 0 ] && [ "${WORKERS:-2}" -ge 2 ]; then expect_idle=1; fi
        $SUDO python3 "$DEPLOY_DIR/deploy-config.py" health "$STATE_HOME/.tok/scan" "${BIND:-127.0.0.1:49999}" "${HEALTH_WAIT:-300}" "$expect_idle"
    fi
}
