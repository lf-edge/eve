FROM lfedge/eve-alpine:61f5ee858943c9c4aacb3dc580c6e5ea793fc05d AS tools

COPY collected_sources.tar.gz /var/collected_sources.tar.gz
RUN mkdir -p /var/sources && tar -C /var/sources -xzf /var/collected_sources.tar.gz

FROM scratch
COPY --from=tools /var/sources /
