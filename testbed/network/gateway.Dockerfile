# Virtual gateway: routes between iot_lan and upstream, captures on the LAN side.
# nftables is installed now so enforcement experiments (Member 4) use the same image.
FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends \
      tcpdump iproute2 nftables procps ca-certificates \
    && rm -rf /var/lib/apt/lists/*
RUN mkdir -p /captures
COPY capture.sh /usr/local/bin/capture.sh
RUN chmod +x /usr/local/bin/capture.sh
ENTRYPOINT ["/usr/local/bin/capture.sh"]
