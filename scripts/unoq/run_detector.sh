#!/usr/bin/env bash
# Start W-SENTRY on the UNO Q with the real kernel firewall. Ctrl+C stops it and removes its rules.
#   bash ~/w-sentry/scripts/unoq/run_detector.sh
# The LED matrix and the D2 button are driven by the wsentry-lights App Lab app
# (scripts/unoq/install_lights_app.sh), so do NOT add --lights bridge while that app runs:
# two button readers would cancel each press. --lights bridge is only for running without the app.
cd "$HOME/w-sentry"
exec sudo "$HOME/w-sentry/.venv/bin/python" scripts/detector_server.py --enforce iptables --threads 4 "$@"
