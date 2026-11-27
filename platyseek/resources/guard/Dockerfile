FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends iptables \
    && rm -rf /var/lib/apt/lists/*
COPY start.sh /opt/start.sh
RUN sed -i 's/\r$//' /opt/start.sh && chmod 755 /opt/start.sh
ENTRYPOINT ["/opt/start.sh"]
