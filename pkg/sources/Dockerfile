FROM lfedge/eve-alpine:55cb0e8dc93f7ebabcad339df6dc9b4dca05b317 as tools

COPY collected_sources.tar.gz /var/collected_sources.tar.gz
RUN mkdir -p /var/sources && tar -C /var/sources -xzf /var/collected_sources.tar.gz

FROM scratch
COPY --from=tools /var/sources /
