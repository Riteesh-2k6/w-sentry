FROM eclipse-mosquitto:2
# iproute2 for the static route back to the IoT LAN through the virtual gateway (ADR-007)
RUN apk add --no-cache iproute2
COPY mosquitto.conf acl_anonymous.conf acl_operator.conf /mosquitto/config/
# Testbed-only credential (also in testbed/attackers/attack.py); never reused anywhere.
RUN mosquitto_passwd -b -c /mosquitto/config/passwd operator iot-demo-pass \
    && chown mosquitto:mosquitto /mosquitto/config/passwd /mosquitto/config/acl_*.conf \
    && chmod 0600 /mosquitto/config/passwd
