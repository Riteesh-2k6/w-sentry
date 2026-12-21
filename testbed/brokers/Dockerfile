FROM eclipse-mosquitto:2
# iproute2 for the static route back to the IoT LAN through the virtual gateway (ADR-007)
RUN apk add --no-cache iproute2
COPY mosquitto.conf /mosquitto/config/mosquitto.conf
