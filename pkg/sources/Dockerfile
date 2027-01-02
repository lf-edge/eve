FROM lfedge/eve-alpine:a026d7bc686ba6bd5ee5e53ce07a22cc09ec419f AS tools

COPY collected_sources.tar.gz /var/collected_sources.tar.gz
RUN mkdir -p /var/sources && tar -C /var/sources -xzf /var/collected_sources.tar.gz

FROM scratch
COPY --from=tools /var/sources /
