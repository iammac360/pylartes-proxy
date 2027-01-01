FROM rust:1.100.1-bookworm@sha256:ee8a3230f0354f37138a93947f3e75893448215e160623e125340aa2da114b1d AS build
WORKDIR /app
COPY Cargo.lock Cargo.toml ./
COPY src src
RUN cargo build --release --locked --no-default-features

# Optional test image. Neither the lab executable nor its tools enter the runtime.
FROM build AS validation
RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
    clamav-daemon openssl python3-venv && rm -rf /var/lib/apt/lists/*
COPY config.example.toml ./
COPY tests tests
COPY fuzz/seeds fuzz/seeds
COPY bench bench
RUN python3 -m venv /opt/lab && /opt/lab/bin/pip install --require-hashes -r tests/requirements.txt
RUN cargo test --release --locked && cargo build --release --locked --features loopback-lab
ENV PATH="/opt/lab/bin:/usr/sbin:${PATH}" PYTHONDONTWRITEBYTECODE=1
USER 65532:65532
CMD ["sh", "-ec", "python bench/check.py --clamd && python tests/security.py && python tests/workers.py --clamd && python tests/tenants.py --clamd"]

FROM debian:bookworm-slim@sha256:8fc23199a66929a35c183c2592c022cd5a99f07fd512fc0e1b9cee4b7329fe2c
COPY --from=build /app/target/release/pylartes /usr/local/bin/pylartes
USER 65532:65532
ENTRYPOINT ["/usr/local/bin/pylartes"]
CMD ["/etc/pylartes/config.toml"]
