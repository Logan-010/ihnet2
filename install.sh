#!/bin/sh
set -eu

VERSION="v0.3.0"
BASE_URL="https://github.com/Logan-010/ihnet2/releases/download/${VERSION}"

MODE="${1:-system}"

need_cmd() {
    command -v "$1" >/dev/null 2>&1 || {
        echo "Missing required command: $1"
        exit 1
    }
}

if [ "$MODE" = "user" ]; then
    INSTALL_DIR="${HOME}/.local/bin"
    SERVICE_MODE="user"
else
    INSTALL_DIR="/usr/local/bin"
    SERVICE_MODE="system"

    if [ "$(id -u)" -ne 0 ]; then
        echo "Run system install as root (\"sudo $0\")."
        echo "Or run \"$0 user\" for a user installation."
        exit 1
    fi
fi

OS="$(uname -s)"
ARCH="$(uname -m)"

case "$OS" in
Linux)
    PLATFORM="linux"
    ;;
Darwin)
    PLATFORM="macos"
    ;;
*)
    echo "Unsupported OS: $OS"
    exit 1
    ;;
esac

case "$ARCH" in
x86_64|amd64)
    ARCH="amd64"
    ;;
aarch64|arm64)
    ARCH="aarch64"
    ;;
i386|i486|i586|i686)
    ARCH="i686"
    ;;
*)
    echo "Unsupported architecture: $ARCH"
    exit 1
    ;;
esac

need_cmd tar

TMPDIR="$(mktemp -d)"
trap 'rm -rf "$TMPDIR"' EXIT

ARCHIVE="$TMPDIR/ihnet2.tar.gz"
URL="${BASE_URL}/ihnet2-${ARCH}-${PLATFORM}.tar.gz"

echo "Downloading $URL"

if command -v curl >/dev/null 2>&1; then
    curl -L "$URL" -o "$ARCHIVE"
elif command -v wget >/dev/null 2>&1; then
    wget -O "$ARCHIVE" "$URL"
else
    echo "Need curl or wget installed."
    exit 1
fi

echo "Extracting..."

tar -xzf "$ARCHIVE" -C "$TMPDIR"

mkdir -p "$INSTALL_DIR"
install -m 755 "$TMPDIR/ihnet2" "$INSTALL_DIR/ihnet2"

if [ "$SERVICE_MODE" = "user" ]; then
ln -s "$INSTALL_DIR/ihnet2" "$HOME/ihnet2"
fi

echo "Installed binary: $INSTALL_DIR/ihnet2"

# The installer can also download releases that predate the daemon subcommands.
DAEMON_ARGS="daemon"
DAEMON_PLIST_ARGS="<string>daemon</string>"
if "$INSTALL_DIR/ihnet2" daemon up --help >/dev/null 2>&1; then
    DAEMON_ARGS="daemon up --foreground"
    DAEMON_PLIST_ARGS="<string>daemon</string>
        <string>up</string>
        <string>--foreground</string>"
fi

########################################
# systemd
########################################

install_systemd() {

if [ "$SERVICE_MODE" = "user" ]; then

    mkdir -p "$HOME/.config/systemd/user"

    cat >"$HOME/.config/systemd/user/ihnet2.service" <<EOF
[Unit]
Description=ihnet2 daemon up -f
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStart=$INSTALL_DIR/ihnet2 $DAEMON_ARGS
Restart=always
RestartSec=5

[Install]
WantedBy=default.target
EOF

    systemctl --user daemon-reload
    systemctl --user enable ihnet2.service
    systemctl --user restart ihnet2.service

    echo "Installed user systemd service."

else

    mkdir -p /etc/systemd/system

    cat >/etc/systemd/system/ihnet2.service <<EOF
[Unit]
Description=ihnet2 daemon up -f
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStart=$INSTALL_DIR/ihnet2 $DAEMON_ARGS
Restart=always
RestartSec=5

[Install]
WantedBy=multi-user.target
EOF

    systemctl daemon-reload
    systemctl enable ihnet2.service
    systemctl restart ihnet2.service

    echo "Installed system systemd service."

fi
}


########################################
# runit
########################################

install_runit() {

if [ "$SERVICE_MODE" = "user" ]; then

    mkdir -p "$HOME/.config/runit/ihnet2"

    cat >"$HOME/.config/runit/ihnet2/run" <<EOF
#!/bin/sh
exec $INSTALL_DIR/ihnet2 $DAEMON_ARGS
EOF

    chmod +x "$HOME/.config/runit/ihnet2/run"

    if command -v runsv >/dev/null 2>&1; then
        runsv "$HOME/.config/runit/ihnet2" >/dev/null 2>&1 &

        echo "Started user runit service."
    else
        echo "Installed user runit service."
        echo "runsv was not found; start it manually with:"
        echo "runsv $HOME/.config/runit/ihnet2"
    fi

else

    mkdir -p /etc/sv/ihnet2

    cat >/etc/sv/ihnet2/run <<EOF
#!/bin/sh
exec $INSTALL_DIR/ihnet2 $DAEMON_ARGS
EOF

    chmod +x /etc/sv/ihnet2/run

    if [ -d /run/runit/service ]; then
        ln -sf /etc/sv/ihnet2 /run/runit/service/ihnet2
    elif [ -d /var/service ]; then
        ln -sf /etc/sv/ihnet2 /var/service/ihnet2
    else
        echo "Could not determine runit service directory."
        exit 1
    fi

    echo "Installed system runit service."

fi
}


########################################
# launchd
########################################

install_launchd() {

if [ "$SERVICE_MODE" = "user" ]; then

    mkdir -p "$HOME/Library/LaunchAgents"

    cat >"$HOME/Library/LaunchAgents/com.ihnet2.daemon.plist" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN"
"http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Label</key>
    <string>com.ihnet2.daemon</string>

    <key>ProgramArguments</key>
    <array>
        <string>$INSTALL_DIR/ihnet2</string>
        $DAEMON_PLIST_ARGS
    </array>

    <key>RunAtLoad</key>
    <true/>

    <key>KeepAlive</key>
    <true/>
</dict>
</plist>
EOF

    launchctl bootout gui/$(id -u) "$HOME/Library/LaunchAgents/com.ihnet2.daemon.plist" 2>/dev/null || true
    launchctl bootstrap gui/$(id -u) "$HOME/Library/LaunchAgents/com.ihnet2.daemon.plist"

    echo "Installed user launchd agent."

else

    mkdir -p /Library/LaunchDaemons

    cat >/Library/LaunchDaemons/com.ihnet2.daemon.plist <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN"
"http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Label</key>
    <string>com.ihnet2.daemon</string>

    <key>ProgramArguments</key>
    <array>
        <string>$INSTALL_DIR/ihnet2</string>
        $DAEMON_PLIST_ARGS
    </array>

    <key>RunAtLoad</key>
    <true/>

    <key>KeepAlive</key>
    <true/>
</dict>
</plist>
EOF

    launchctl bootstrap system /Library/LaunchDaemons/com.ihnet2.daemon.plist

    echo "Installed system launchd service."

fi
}


########################################

if [ "$PLATFORM" = "linux" ]; then

    if command -v systemctl >/dev/null 2>&1; then
        install_systemd
    elif command -v runsvdir >/dev/null 2>&1 || [ -d /etc/sv ]; then
        install_runit
    else
        echo "No supported init system detected."
        exit 1
    fi

else
    install_launchd
fi

echo "Installation complete."
echo "Binary: $INSTALL_DIR/ihnet2"
