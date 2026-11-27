FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends \
    chromium xvfb x11vnc novnc python3-websockify fonts-dejavu-core ca-certificates tini \
    pulseaudio ffmpeg \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --uid 10001 --create-home researcher
COPY browser/policies.json /opt/policies.json
COPY browser/policy.py /opt/policy.py
RUN mkdir -p /etc/chromium/policies/managed \
    && ln -s /tmp/policies.json /etc/chromium/policies/managed/platyseek.json
COPY browser/start.sh /opt/start.sh
COPY browser/viewer.py /opt/viewer.py
COPY browser/index.html /usr/share/novnc/index.html
COPY branding/logo.png /usr/share/novnc/logo.png
RUN sed -i 's/\r$//' /opt/start.sh && chmod 755 /opt/start.sh
USER 10001:10001
ENV HOME=/tmp/home
ENTRYPOINT ["/usr/bin/tini", "--", "/opt/start.sh"]
