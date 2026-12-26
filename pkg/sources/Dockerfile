FROM lfedge/eve-alpine:af5b9eebf4d23ae5270945ae672a835ec5e24ad1 AS tools

COPY collected_sources.tar.gz /var/collected_sources.tar.gz
RUN mkdir -p /var/sources && tar -C /var/sources -xzf /var/collected_sources.tar.gz

FROM scratch
COPY --from=tools /var/sources /
