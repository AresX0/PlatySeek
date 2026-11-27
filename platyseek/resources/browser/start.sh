#!/bin/sh
set -eu
mkdir -p "$HOME" /tmp/downloads /tmp/profile
python3 /opt/policy.py
export XDG_RUNTIME_DIR=/tmp/pulse-runtime
mkdir -p "$XDG_RUNTIME_DIR"
chmod 700 "$XDG_RUNTIME_DIR"
pulseaudio --start --exit-idle-time=-1 --load="module-null-sink sink_name=research"
export DISPLAY=:99
Xvfb :99 -screen 0 1440x900x24 -nolisten tcp &
xvfb_pid=$!
trap 'kill "$xvfb_pid" ${vnc_pid:-} ${browser_pid:-} ${web_pid:-} 2>/dev/null || true' EXIT INT TERM
for attempt in 1 2 3 4 5; do
    test -S /tmp/.X11-unix/X99 && break
    sleep 1
done
test -S /tmp/.X11-unix/X99
x11vnc -display :99 -localhost -rfbport 5900 -nopw -forever -shared \
    -nosel -noprimary -nosetclipboard -noxdamage &
vnc_pid=$!
chromium --disable-setuid-sandbox --user-data-dir=/tmp/profile \
    --disable-quic --disable-gpu \
    --proxy-server="socks5://${TOR_IP:?}:9050" --proxy-bypass-list="<-loopback>" \
    --host-resolver-rules="MAP * ~NOTFOUND, EXCLUDE ${TOR_IP}" \
    https://check.torproject.org/ &
browser_pid=$!
sleep 5
kill -0 "$browser_pid"
python3 /opt/viewer.py &
web_pid=$!
wait "$web_pid"
