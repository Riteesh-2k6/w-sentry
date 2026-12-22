#!/bin/bash
# Run scenarios one after another in ONE WSL session (the distro stops ~30 s after the last
# session), and copy each run's raw directory to the shared V2 checkout given as $SHARED.
#   bash testbed/orchestration/run_batch.sh <duration_s> <scenario> [<scenario> ...]
cd "$(dirname "$0")/../.."
sysctl -w net.bridge.bridge-nf-call-iptables=0 >/dev/null
dur=$1; shift
for sc in "$@"; do
  python3 testbed/orchestration/run_experiment.py --scenario "$sc" --duration "$dur" > "/tmp/run_$sc.log" 2>&1
  rc=$?
  m=$(ls -t dataset/manifests/*_"$sc".json 2>/dev/null | head -1)
  echo "$sc rc=$rc manifest=$m"
  [ $rc -ne 0 ] && tail -5 "/tmp/run_$sc.log"
  if [ -n "$m" ] && [ -n "$SHARED" ]; then
    id=$(basename "$m" .json); mkdir -p "$SHARED/dataset/raw/$id"; cp -r "dataset/raw/$id/." "$SHARED/dataset/raw/$id/"
  fi
done
