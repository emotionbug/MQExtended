FROM rust:1.100.1-bookworm@sha256:e8e9a26557403bec5a37ba8b0c3f57ec0992f984ade7dee820071ab418a86b85 AS build
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY crates ./crates
COPY sql ./sql
COPY LICENSE THIRD-PARTY-NOTICES ./
COPY packaging ./packaging
COPY scripts ./scripts
ARG MQX_LITE=false
RUN case "$MQX_LITE" in \
      true) ./scripts/stage-linux.sh --lite /bundle ;; \
      false) ./scripts/stage-linux.sh /bundle ;; \
      *) exit 2 ;; \
    esac && gzip -9n /bundle/THIRD-PARTY-NOTICES /bundle/RUST-COPYRIGHT.html

FROM debian:bookworm-slim@sha256:734a72b3d6142a71993b4bc580ca01d8ca687f77a2c422d96a961d3376b179bc
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates curl libssl3 \
    && rm -rf /var/lib/apt/lists/*
COPY --from=build /bundle/bin/mqextended /usr/local/bin/mqextended
COPY --from=build /bundle/share/mqextended/sql /usr/share/mqextended/sql/
COPY --from=build /bundle/LICENSE /bundle/THIRD-PARTY-NOTICES.gz /bundle/RUST-COPYRIGHT.html.gz /usr/share/doc/mqextended/
USER 65532:65532
ENTRYPOINT ["mqextended"]
