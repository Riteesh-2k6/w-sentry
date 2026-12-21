# Attacker image: Scapy for the rate-limited floods and sweep (raw L3 sends), paho for MQTT benign/abuse traffic; the port scan uses
# only stdlib sockets. iproute2 sets the default route through the gateway, like the devices.
# Scapy sends via a raw socket and needs no libpcap for L3 transmission; NET_RAW is granted
# in compose. The container is attached to iot_lan only.
FROM python:3.12-slim
RUN apt-get update && apt-get install -y --no-install-recommends iproute2 \
    && rm -rf /var/lib/apt/lists/* \
    && pip install --no-cache-dir scapy==2.6.1 paho-mqtt==2.1.0
WORKDIR /app
COPY . /app
