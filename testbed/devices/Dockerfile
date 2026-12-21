# Base image for every Python virtual device: paho-mqtt for MQTT devices, iproute2 to point
# the default route at the virtual gateway. CoAP/Modbus devices add their libraries later.
FROM python:3.12-slim
RUN apt-get update && apt-get install -y --no-install-recommends iproute2 \
    && rm -rf /var/lib/apt/lists/* \
    && pip install --no-cache-dir paho-mqtt==2.1.0
WORKDIR /app
COPY . /app
