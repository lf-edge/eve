FROM lfedge/eve-alpine:9377951436789a28cc7e8dfc0ab8b02e89b7c86f AS tools

COPY collected_sources.tar.gz /var/collected_sources.tar.gz
RUN mkdir -p /var/sources && tar -C /var/sources -xzf /var/collected_sources.tar.gz

FROM scratch
COPY --from=tools /var/sources /
