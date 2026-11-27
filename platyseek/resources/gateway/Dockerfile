FROM golang:1.26-bookworm AS snowflake
RUN CGO_ENABLED=0 GOBIN=/out go install \
    gitlab.torproject.org/tpo/anti-censorship/pluggable-transports/snowflake/v2/client@v2.15.4 \
    && cp /go/pkg/mod/gitlab.torproject.org/tpo/anti-censorship/pluggable-transports/snowflake/v2@v2.15.4/LICENSE /out/SNOWFLAKE-LICENSE
FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends tor python3 ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --uid 10001 --create-home gateway
COPY torrc /etc/tor/torrc
COPY snowflake.conf /etc/tor/snowflake.conf
COPY proxy.py /opt/proxy.py
COPY --from=snowflake /out/client /usr/local/bin/snowflake-client
COPY --from=snowflake /out/SNOWFLAKE-LICENSE /usr/share/doc/snowflake-client/LICENSE
USER 10001:10001
ENTRYPOINT ["python3", "/opt/proxy.py"]
