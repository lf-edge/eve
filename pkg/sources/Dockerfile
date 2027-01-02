FROM lfedge/eve-alpine:7449beacc564244f445a07d9d5815e7ed6b4f9e4 as tools

COPY collected_sources.tar.gz /var/collected_sources.tar.gz
RUN mkdir -p /var/sources && tar -C /var/sources -xzf /var/collected_sources.tar.gz

FROM scratch
COPY --from=tools /var/sources /
