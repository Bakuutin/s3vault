# s3vault proxy image (`s3vault serve`), built entirely inside the container.
#
#   podman build --platform linux/amd64 -t localhost/s3vault:<tag> -f deploy/proxy/Dockerfile .
#
# Runtime needs: glibc and libgcc only. SQLCipher and OpenSSL are vendored (statically linked), and
# reqwest uses rustls with the bundled webpki roots, so ca-certificates is not installed.
# Limit build parallelism on small machines: --build-arg JOBS=2
FROM docker.io/library/rust:1-bookworm AS build
ARG JOBS=0
WORKDIR /src
COPY . .
RUN if [ "$JOBS" != 0 ]; then export CARGO_BUILD_JOBS="$JOBS"; fi \
 && cargo build --release --locked -p s3vault \
 && install -D target/release/s3vault /out/s3vault

FROM docker.io/library/debian:bookworm-slim
# UID/GID 991 is an example: use the uid that owns the data dir (/var/lib/s3vault) on the host.
RUN groupadd --system --gid 991 s3vault \
 && useradd --system --uid 991 --gid 991 --no-create-home --home-dir /var/lib/s3vault --shell /usr/sbin/nologin s3vault
COPY --from=build /out/s3vault /usr/local/bin/s3vault
USER 991:991
ENTRYPOINT ["/usr/local/bin/s3vault"]
CMD ["serve","--config","/etc/s3vault/config.toml"]
