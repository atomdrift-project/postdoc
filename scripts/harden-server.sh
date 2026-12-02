#!/bin/sh
# Harden a Debian, Ubuntu or Fedora host: lock sshd down to public keys on
# port 32022 (pentest ATD-01-006) without risking a lockout, and keep every
# package up to date. Run it twice, as the user you log in as; it elevates
# through sudo itself:
#
#   ssh HOST sh -s < scripts/harden-server.sh                               # stage 1
#   ssh -p 32022 -o ControlPath=none HOST sh -s < scripts/harden-server.sh  # stage 2
#
# SSH_PORT=N picks another port where 32022 is blocked upstream, on both runs:
#
#   ssh HOST SSH_PORT=8447 sh -s < scripts/harden-server.sh
#   ssh -p 8447 -o ControlPath=none HOST SSH_PORT=8447 sh -s < scripts/harden-server.sh
#
# SSH. Stage 1 adds port 32022, which accepts public keys and nothing else,
# and leaves port 22 exactly as it was. Stage 2 closes port 22, makes keys the
# only way in everywhere, admits only the account that ran it, and turns off
# forwarding and ~/.ssh/rc, none of which rollout uses. It only runs from a
# session that arrived on 32022. That session proves a key login works for
# that account through sshd, SELinux and every firewall in the path before
# anything that could lock you out is touched. A run from anywhere else
# repeats stage 1, or leaves a finished host's drop-in as it is.
#
# Settings go in one drop-in that sorts ahead of the distribution's (Ubuntu's
# cloud-init enables passwords in 50-cloud-init.conf; sshd keeps the first
# value it reads). Each change is checked with `sshd -t` and `sshd -T` and
# must be listening after the reload, or the previous drop-in is restored.
#
# Updates. Both stages set them up. Every hour, at a minute fixed by a hash of
# the host's name so reboots spread across the fleet, the host refreshes its
# package metadata and installs every stable update:
#
#   Debian, Ubuntu  unattended-upgrades over the security and -updates pockets.
#                   needrestart restarts services still running replaced
#                   libraries; a new kernel reboots.
#   Fedora          dnf automatic, every update (Fedora's security tagging is
#                   unreliable); reboots when dnf says an update needs one.
#
# Moving a timer's schedule can make it fire right away, so the first update,
# and a reboot, may follow within minutes. Rerunning changes nothing.

PORT=${SSH_PORT:-32022}
DROPIN=/etc/ssh/sshd_config.d/00-atomdrift-hardening.conf

log() { printf '==> %s\n' "$*"; }
warn() { printf 'warning: %s\n' "$*" >&2; }
die() { printf 'error: %s\n' "$*" >&2; exit 1; }

# have NEEDLE HAYSTACK: whether HAYSTACK has the line NEEDLE.
have() { printf '%s\n' "$2" | grep -qxF -- "$1"; }

# put PATH: installs stdin as PATH, root-owned 0644, when it differs.
put() {
    cat > "$tmp/put"
    if ! $SUDO cmp -s "$tmp/put" "$1" 2>/dev/null; then
        log "writing $1"
        $SUDO install -d -m 0755 "$(dirname "$1")"
        $SUDO install -m 0644 -o root -g root "$tmp/put" "$1"
    fi
}

# --- SSH ---------------------------------------------------------------------

render() {
    if [ "$1" = final ]; then
        cat <<EOF
# Managed by postdoc scripts/harden-server.sh: stage 2 of 2. Edits are overwritten.
Port $PORT
AuthenticationMethods publickey
PubkeyAuthentication yes
PasswordAuthentication no
KbdInteractiveAuthentication no
PermitEmptyPasswords no
AllowUsers $login_user
DisableForwarding yes
PermitUserRC no
EOF
    else
        cat <<EOF
# Managed by postdoc scripts/harden-server.sh: stage 1 of 2. Edits are overwritten.
# Port 22 is untouched until a key login over port $PORT runs stage 2.
Port 22
Port $PORT
Match LocalPort $PORT
	AuthenticationMethods publickey
	PubkeyAuthentication yes
	PasswordAuthentication no
	KbdInteractiveAuthentication no
EOF
    fi
}

# Puts the previous drop-in back, or removes ours if there was none.
restore() {
    if [ -f "$tmp/previous" ]; then
        $SUDO install -m 0644 -o root -g root "$tmp/previous" "$DROPIN"
    else
        $SUDO rm -f "$DROPIN"
    fi
}

# Prints why the installed configuration is wrong for STAGE, or nothing.
problems() {
    $SUDO sshd -t 2>&1 || return 0
    # What a login on $PORT gets, for the caller and for root, from the
    # caller's address. -C is required: sshd -T refuses a Match LocalPort
    # without a connection to evaluate it against.
    users=$login_user
    [ "$login_user" = root ] || users="$users root"
    for user in $users; do
        if ! conn=$($SUDO sshd -T -C "user=$user,host=$client_addr,addr=$client_addr,lport=$PORT" 2>&1); then
            printf '%s\n' "$conn"
            continue
        fi
        # OpenSSH 10 prints keywords capitalized (PasswordAuthentication); 9 in lowercase.
        conn=$(printf '%s\n' "$conn" | awk '{ $1 = tolower($1); print }')
        for setting in "authenticationmethods publickey" "pubkeyauthentication yes" \
                       "passwordauthentication no" "kbdinteractiveauthentication no"; do
            have "$setting" "$conn" || echo "$user on port $PORT: want '$setting'"
        done
    done
    if [ "$1" = final ]; then
        for setting in "disableforwarding yes" "permituserrc no"; do
            have "$setting" "$conn" || echo "port $PORT: want '$setting'"
        done
        # A rerun off $PORT keeps the account the stage 2 session admitted.
        if [ "$session_port" = "$PORT" ] && { ! have "allowusers $login_user" "$conn" ||
            [ "$(printf '%s\n' "$conn" | grep -c '^allowusers ')" -ne 1 ]; }; then
            echo "port $PORT: want 'allowusers $login_user' and no other AllowUsers"
        fi
    fi
    # Port is not allowed in a Match block, so any connection shows every port.
    ports=$(printf '%s\n' "$conn" | awk '$1 == "port" { print $2 }' | sort -n | tr '\n' ' ')
    want="22 $PORT "
    [ "$1" = stage1 ] || want="$PORT "
    [ "$ports" = "$want" ] ||
        echo "sshd would listen on ports ${ports:-none}, want $want; is Port or ListenAddress set elsewhere in /etc/ssh?"
}

# Lets sshd bind $PORT under SELinux and admits it through the host firewall.
open_port() {
    if command -v getenforce >/dev/null 2>&1 && [ "$(getenforce)" != Disabled ]; then
        command -v semanage >/dev/null 2>&1 ||
            die "semanage is required to let sshd bind port $PORT under SELinux (dnf install policycoreutils-python-utils)"
        if ! $SUDO semanage port -l | awk -v p="$PORT" '$1 == "ssh_port_t" && $2 == "tcp" {
                for (i = 3; i <= NF; i++) { sub(",", "", $i); if ($i == p) found = 1 } } END { exit !found }'; then
            log "labeling tcp/$PORT ssh_port_t for SELinux"
            $SUDO semanage port -a -t ssh_port_t -p tcp "$PORT" 2>/dev/null ||
                $SUDO semanage port -m -t ssh_port_t -p tcp "$PORT"
        fi
    fi
    if command -v firewall-cmd >/dev/null 2>&1 && $SUDO firewall-cmd --state >/dev/null 2>&1; then
        log "firewalld: allowing tcp/$PORT in the default zone"
        $SUDO firewall-cmd --quiet --add-port="$PORT/tcp"
        $SUDO firewall-cmd --quiet --permanent --add-port="$PORT/tcp"
    elif command -v ufw >/dev/null 2>&1 && $SUDO ufw status | grep -q '^Status: active'; then
        log "ufw: allowing tcp/$PORT"
        $SUDO ufw allow "$PORT/tcp" >/dev/null
    else
        log "no active firewalld or ufw; any other firewall, the provider's included, must admit tcp/$PORT"
    fi
}

# Removes the host firewall's port 22 rules once sshd has stopped listening there.
close_22() {
    if command -v firewall-cmd >/dev/null 2>&1 && $SUDO firewall-cmd --state >/dev/null 2>&1; then
        log "firewalld: removing the ssh service from the default zone"
        $SUDO firewall-cmd --quiet --remove-service=ssh
        $SUDO firewall-cmd --quiet --permanent --remove-service=ssh
    elif command -v ufw >/dev/null 2>&1 && $SUDO ufw status | grep -q '^Status: active'; then
        for rule in OpenSSH 22/tcp 22; do
            if $SUDO ufw status | grep -Eq "^${rule}[[:space:]]+ALLOW"; then
                log "ufw: deleting 'allow $rule'"
                $SUDO ufw delete allow "$rule" >/dev/null
            fi
        done
    fi
}

reload_sshd() {
    if systemctl is-active --quiet ssh.socket; then
        # Ubuntu 24.04+ listens through ssh.socket, whose generator reads Port
        # from sshd_config on daemon-reload. Sessions outlive the restart.
        log "restarting ssh.socket"
        $SUDO systemctl daemon-reload && $SUDO systemctl restart ssh.socket
    elif systemctl cat ssh.service >/dev/null 2>&1; then
        log "reloading ssh.service"
        $SUDO systemctl reload ssh.service
    else
        log "reloading sshd.service"
        $SUDO systemctl reload sshd.service
    fi
}

listening() { ss -Hltn "sport = :$1" | grep -q .; }

# Waits up to ten seconds for sshd to listen on every port in $1.
wait_listening() {
    tries=0
    while [ "$tries" -lt 10 ]; do
        up=1
        for p in $1; do listening "$p" || up=0; done
        [ "$up" -eq 0 ] || return 0
        tries=$((tries + 1))
        sleep 1
    done
    return 1
}

harden_ssh() {
    command -v sshd >/dev/null 2>&1 || die "sshd not found"

    # Stage 2 needs a session on $PORT, and is never undone by a later run.
    stage=stage1
    if [ "$session_port" = "$PORT" ] || $SUDO grep -q 'stage 2 of 2' "$DROPIN" 2>/dev/null; then
        stage=final
    fi
    log "ssh: ${login_user}, session on port ${session_port:-none (not ssh)}, applying $stage"
    if [ "$stage" = stage1 ] && [ -z "$session" ] && [ "$(id -u)" -eq 0 ] && [ -n "${SUDO_USER:-}" ]; then
        warn "sudo hid this ssh session's port; run 'sh harden-server.sh' without sudo for stage 2"
    fi

    open_port

    if $SUDO test -f "$DROPIN"; then $SUDO cat "$DROPIN" > "$tmp/previous"; fi
    if [ "$stage" = final ] && [ "$session_port" != "$PORT" ]; then
        # Only a session on $PORT proves whose key works, so only one may
        # rewrite AllowUsers. Anything else keeps the finished drop-in.
        log "ssh already finished; keeping $DROPIN as it is"
        cp "$tmp/previous" "$tmp/new"
    else
        render "$stage" > "$tmp/new"
    fi
    changed=0
    if ! cmp -s "$tmp/new" "$tmp/previous" 2>/dev/null; then
        log "writing $DROPIN"
        $SUDO install -m 0644 -o root -g root "$tmp/new" "$DROPIN"
        changed=1
    fi

    issues=$(problems "$stage") || issues="${issues:-could not inspect the sshd configuration}"
    if [ -n "$issues" ]; then
        [ "$changed" -eq 0 ] || restore
        printf '%s\n' "$issues" >&2
        die "sshd configuration rejected; $DROPIN is as it was and sshd was not reloaded"
    fi
    # Root expands the glob: sshd_config.d is 0700 on Fedora.
    for file in $($SUDO sh -c 'grep -lEi "^[[:space:]]*Match[[:space:]]" /etc/ssh/sshd_config /etc/ssh/sshd_config.d/*.conf 2>/dev/null' || true); do
        [ "$file" = "$DROPIN" ] ||
            warn "$file has Match blocks, which can override these settings for the connections they match"
    done

    want_ports=$PORT
    [ "$stage" = final ] || want_ports="22 $PORT"
    if [ "$changed" -eq 1 ]; then
        if ! reload_sshd || ! wait_listening "$want_ports"; then
            restore
            reload_sshd || warn "reloading the restored configuration failed too; check 'systemctl status' for sshd"
            die "sshd was not listening on ports $want_ports after the reload; restored the previous configuration"
        fi
    fi

    if [ "$stage" = final ]; then
        close_22
        ! listening 22 || warn "something still listens on port 22"
    fi
}

# --- Updates -----------------------------------------------------------------

# schedule TIMER REFRESH: runs TIMER hourly at this host's minute, refreshing
# metadata first with REFRESH. A failed refresh still upgrades, from the old
# metadata.
schedule() {
    systemctl cat "$1" >/dev/null 2>&1 || die "$1 not found"
    put "/etc/systemd/system/${1%.timer}.service.d/atomdrift-refresh.conf" <<EOF
# Managed by postdoc scripts/harden-server.sh. Edits are overwritten.
[Service]
ExecStartPre=-$2
EOF
    put "/etc/systemd/system/$1.d/atomdrift-schedule.conf" <<EOF
# Managed by postdoc scripts/harden-server.sh. Edits are overwritten.
[Timer]
OnCalendar=
OnCalendar=*-*-* *:$minute:00
RandomizedDelaySec=0
EOF
    $SUDO systemctl daemon-reload
    $SUDO systemctl enable --now --quiet "$1"
    # Empty while a run the timer missed is catching up.
    next=$(systemctl show -P NextElapseUSecRealtime "$1")
    log "$1: next run ${next:-now}"
}

apt_setup() {
    missing=""
    for package in unattended-upgrades needrestart; do
        dpkg-query -W -f='${Status}' "$package" 2>/dev/null | grep -q 'ok installed' ||
            missing="$missing $package"
    done
    if [ -n "$missing" ]; then
        log "installing$missing"
        # shellcheck disable=SC2086 # $missing is a list of package names.
        out=$($SUDO env DEBIAN_FRONTEND=noninteractive apt-get update 2>&1 &&
              $SUDO env DEBIAN_FRONTEND=noninteractive apt-get install -y $missing 2>&1) ||
            die "could not install$missing:
$out"
    fi
    # Sorts after 20auto-upgrades and 50unattended-upgrades, so these values
    # win. "always" lets the hourly timer decide; apt.systemd.daily otherwise
    # skips a run within a day of the last. Each origin line matches only its
    # own distribution's -updates pocket. The lock timeout makes a deploy's
    # apt-get wait out an upgrade instead of failing.
    put /etc/apt/apt.conf.d/52atomdrift-auto-updates <<'EOF'
// Managed by postdoc scripts/harden-server.sh. Edits are overwritten.
APT::Periodic::Update-Package-Lists "1";
APT::Periodic::Unattended-Upgrade "always";
Unattended-Upgrade::Origins-Pattern:: "origin=Debian,codename=${distro_codename}-updates";
Unattended-Upgrade::Allowed-Origins:: "Ubuntu:${distro_codename}-updates";
Unattended-Upgrade::Automatic-Reboot "true";
Unattended-Upgrade::Automatic-Reboot-WithUsers "true";
Unattended-Upgrade::Automatic-Reboot-Time "now";
DPkg::Lock::Timeout "300";
EOF
    config=$(apt-config dump)
    for setting in 'APT::Periodic::Unattended-Upgrade "always";' \
                   'Unattended-Upgrade::Automatic-Reboot "true";'; do
        printf '%s\n' "$config" | grep -qxF -- "$setting" ||
            die "apt's effective configuration lacks $setting; a later file in /etc/apt/apt.conf.d overrides it"
    done
    # Debian's needrestart only lists stale services and Ubuntu's asks, so
    # neither restarts anything during an unattended run.
    put /etc/needrestart/conf.d/atomdrift.conf <<'EOF'
# Managed by postdoc scripts/harden-server.sh. Edits are overwritten.
$nrconf{restart} = 'a';
EOF
    schedule apt-daily-upgrade.timer "/usr/bin/apt-get update -q"
}

dnf_setup() {
    # Fedora 41 and later ship dnf5; the plugin and timer carry its name.
    if command -v dnf5 >/dev/null 2>&1; then
        package=dnf5-plugin-automatic timer=dnf5-automatic.timer
    else
        package=dnf-automatic timer=dnf-automatic.timer
    fi
    if ! rpm -q "$package" >/dev/null 2>&1; then
        log "installing $package"
        out=$($SUDO dnf install -y "$package" 2>&1) || die "could not install $package:
$out"
    fi
    put /etc/dnf/automatic.conf <<'EOF'
# Managed by postdoc scripts/harden-server.sh. Edits are overwritten.
[commands]
upgrade_type = default
download_updates = yes
apply_updates = yes
reboot = when-needed
EOF
    schedule "$timer" "/usr/bin/dnf makecache --refresh -q"
}

auto_updates() {
    minute=$(printf '%02d' $(( $(uname -n | cksum | cut -d' ' -f1) % 60 )))
    log "updates: hourly at :$minute, rebooting if an update needs it"
    if command -v apt-get >/dev/null 2>&1; then apt_setup
    elif command -v dnf >/dev/null 2>&1; then dnf_setup
    else die "no apt-get or dnf; this supports Debian, Ubuntu and Fedora"
    fi
}

main() {
    set -eu
    PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
    export PATH

    # sudo drops SSH_CONNECTION ("client port server port"), so read it first.
    session=${SSH_CONNECTION:-}
    session_port=${session##* }
    client_addr=${session%% *}
    # Empty off ssh, and "UNKNOWN" over transports like vsock.
    case "$client_addr" in ""|*[!0-9A-Fa-f.:]*) client_addr=127.0.0.1 ;; esac
    # The account that logged in, which is SUDO_USER under sudo.
    login_user=$(id -un)
    if [ "$(id -u)" -eq 0 ] && [ -n "${SUDO_USER:-}" ]; then login_user=$SUDO_USER; fi
    case "$login_user" in
        ""|*[!A-Za-z0-9._-]*) die "unexpected login name '$login_user'" ;;
    esac

    # Above 1024 keeps it clear of 22 and of the ports system services own.
    case "$PORT" in ""|*[!0-9]*) die "SSH_PORT must be a number, not '$PORT'" ;; esac
    [ "$PORT" -gt 1024 ] && [ "$PORT" -le 65535 ] || die "SSH_PORT must be in 1025-65535, not $PORT"
    [ "$(uname -s)" = Linux ] || die "this hardens Linux hosts only"
    SUDO=""
    if [ "$(id -u)" -ne 0 ]; then
        command -v sudo >/dev/null 2>&1 || die "run as root or install sudo"
        SUDO=sudo
    fi
    command -v systemctl >/dev/null 2>&1 || die "systemd is required"
    tmp=$(mktemp -d)
    trap 'rm -rf "$tmp"' EXIT
    log "hardening $(uname -n)"

    # SSH first: its change is in place before an update can start a reboot.
    harden_ssh
    auto_updates

    if [ "$stage" = final ]; then
        log "done: sshd admits only $login_user, by public key, on port $PORT; set 'Port $PORT' for this host in ~/.ssh/config"
    else
        log "stage 1 done: port $PORT accepts only public keys, port 22 is unchanged"
        hint=""
        [ "$PORT" = 32022 ] || hint="SSH_PORT=$PORT "
        log "next: ssh -p $PORT -o ControlPath=none <this host> ${hint}sh -s < scripts/harden-server.sh"
    fi
}

# Everything above is definitions, so `sh -s` has read the whole script
# before anything runs and no command can swallow the rest of it from stdin.
main "$@"
