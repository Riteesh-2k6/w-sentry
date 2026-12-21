# Running the testbed in WSL2 Ubuntu (no Docker Desktop)

Docker Desktop on Windows 11 26H2 failed on this team's laptop with error 1920 on its
AF_UNIX socket files, so the reference host is Docker Engine inside an Ubuntu WSL2 distro.

```powershell
wsl --install -d Ubuntu --no-launch
wsl -d Ubuntu -u root -- bash /mnt/c/Users/<you>/Programming/iot-edge-firewall-v2/deployment/wsl/setup_ubuntu.sh root
```

Then, inside Ubuntu, from the repo (the Windows checkout is visible under `/mnt/c`):

```bash
cd /mnt/c/Users/<you>/Programming/iot-edge-firewall-v2
python3 testbed/orchestration/run_experiment.py --scenario benign_temp_sensor --duration 60
```

Builds read the Windows filesystem through 9p, which is slow the first time only
(images are cached in the distro). Captures and manifests land in the same repo paths
whether the run came from Windows or WSL.
