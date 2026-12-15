# Packs the program scripts/build.sh made (dist/), the same one the release carries.
# No step runs on the target platform, so a multi-platform build needs no emulation.
ARG ALPINE=alpine:3.25@sha256:69447917796609cfd4bc55d0e4989e311549510ca3c5ee4eb768e25dce5f78bc
FROM --platform=$BUILDPLATFORM ${ALPINE} AS unpack
ARG TARGETARCH
COPY dist/nextshell-panel-linux-${TARGETARCH}.tar.gz /panel.tar.gz
RUN mkdir /out /empty && tar -xzf /panel.tar.gz -C /out --strip-components=1

FROM ${ALPINE}
COPY --from=unpack /out/nextshell-panel /usr/local/bin/
COPY --from=unpack /out/LICENSE /licenses/
COPY deploy/entrypoint.sh /usr/local/bin/
COPY --from=unpack --chown=10001:10001 --chmod=700 /empty /data
COPY --from=unpack --chown=10001:10001 --chmod=700 /empty /config
# `user …` in `docker exec` finds the data as ./data and the key here.
WORKDIR /
ENV NEXTSHELL_PANEL_MASTER_KEY=/config/master.key
USER 10001:10001
VOLUME ["/data", "/config"]
EXPOSE 8443
HEALTHCHECK --start-period=10s CMD ["wget", "-q", "--no-check-certificate", "-O", "/dev/null", "https://127.0.0.1:8443/api/sync/v1/info"]
ENTRYPOINT ["entrypoint.sh"]
