#!/usr/bin/env bash
# Kismet + live tshark + backend automation using tmux
# This script starts monitor mode, runs Kismet, writes live capture CSV,
# and runs the Python backend service in separate tmux panes.
# Usage: ./run_kismet_pipeline.sh [interface]

set -euo pipefail
IFACE=${1:-wlan0}
SESSION=kismet_pipeline
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
ROOT_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"

if ! command -v tmux >/dev/null 2>&1; then
  echo "tmux is required. Install with: sudo apt install tmux" >&2
  exit 1
fi

tmux has-session -t "$SESSION" 2>/dev/null && tmux kill-session -t "$SESSION"

tmux new-session -d -s "$SESSION"

# Pane 0: enable monitor mode and run Kismet (starts in /root so logs are written there)
tmux send-keys -t "$SESSION":0 \
  "sudo airmon-ng check kill; sudo airmon-ng start $IFACE; sleep 1; cd /root || true; sudo kismet -c ${IFACE}mon" C-m

# Pane 1: live tshark capture writing CSV into data/input
tmux split-window -h -t "$SESSION"
tmux send-keys -t "$SESSION".1 \
  "sudo tshark -i ${IFACE}mon -l -T fields -E header=y -E separator=, -E quote=d -E occurrence=f -e frame.time_relative -e wlan.sa -e wlan.da -e _ws.col.Protocol -e frame.len -e _ws.col.Info > \"$ROOT_DIR/data/input/live_capture.csv\"" C-m

# Pane 2: Python backend service
tmux split-window -v -t "$SESSION".0
tmux send-keys -t "$SESSION".2 \
  "cd \"$ROOT_DIR\"; . .venv/bin/activate 2>/dev/null || true; python src/backend/app1.py" C-m

echo "Started tmux session '$SESSION'. Attach with: tmux attach -t $SESSION"
