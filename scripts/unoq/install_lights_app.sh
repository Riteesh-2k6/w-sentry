#!/usr/bin/env bash
# Install (or update) and start the W-SENTRY LED-matrix app on the UNO Q. Run ON the board; no sudo needed.
#   bash ~/w-sentry/scripts/unoq/install_lights_app.sh
# It creates the App Lab app ~/ArduinoApps/wsentry-lights, copies in the sketch (MCU: draws the 8x13
# matrix, reads the D2 button) and the Python poller (container: reads the detector's /api/status and
# calls the sketch over the Bridge), then compiles, flashes the STM32 and starts the app.
# The app keeps running across detector restarts; when no detector answers, the matrix shows OFF.
set -euo pipefail
src="$HOME/w-sentry/scripts/unoq/wsentry_lights"
app="$HOME/ArduinoApps/wsentry-lights"

if [ ! -d "$app" ]; then
  arduino-app-cli app new wsentry-lights -d "W-SENTRY status on the LED matrix"
fi
cp "$src/sketch.ino" "$app/sketch/sketch.ino"
cp "$src/main.py" "$app/python/main.py"
sed -i 's/\r$//' "$app/sketch/sketch.ino" "$app/python/main.py"

# Explicit stop + start: `app restart` was seen to stop the app and then refuse to start it
# ("app is running") because the stop had not settled yet.
arduino-app-cli app stop "$app" >/dev/null 2>&1 || true      # fine if it was not running
for i in $(seq 1 15); do
  arduino-app-cli app ps | grep -q 'wsentry-lights' || break
  sleep 1
done
arduino-app-cli app start "$app"
arduino-app-cli app ps
echo "Logs: arduino-app-cli app logs $app   (expect: detector found at http://172.x.0.1:8000)"
