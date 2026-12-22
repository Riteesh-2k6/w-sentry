# Base image for every Python virtual device: paho-mqtt (MQTT), pymodbus (PLC Modbus TCP),
# aiocoap (CoAP), iproute2 to point the default route at the virtual gateway. All three
# libraries are pure Python, so one shared image stays small enough; no second image needed.
FROM python:3.12-slim
RUN apt-get update && apt-get install -y --no-install-recommends iproute2 \
    && rm -rf /var/lib/apt/lists/* \
    && pip install --no-cache-dir paho-mqtt==2.1.0 pymodbus==3.9.2 aiocoap==0.4.12 scapy==2.6.1
WORKDIR /app
COPY . /app
