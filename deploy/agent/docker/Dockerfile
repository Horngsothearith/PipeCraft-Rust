# The standalone Docker bundle contains the Linux release pair instead of Rust sources.
ARG AGENT_BUILD=source
FROM rust:1-slim-bookworm@sha256:47145dcd375f5f2a29b245a79009b5a341c6001cf42e9bff5f5e5ab9f4abf16a AS source
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY crates/pipecraft-app/Cargo.toml crates/pipecraft-app/Cargo.toml
COPY crates/pipecraft-core/ crates/pipecraft-core/
COPY crates/pipecraft-agent/ crates/pipecraft-agent/
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/src/target \
    cargo build --locked --release -p pipecraft-agent --bins && \
    install -D -m 0555 -t /out target/release/pipecraft-agent target/release/pipecraft-runner

FROM scratch AS prebuilt
COPY --chmod=0555 bin/pipecraft-agent bin/pipecraft-runner /out/

FROM ${AGENT_BUILD} AS binaries

FROM scratch AS export
COPY --from=binaries /out/ /bin/

FROM debian:bookworm-slim@sha256:8fc23199a66929a35c183c2592c022cd5a99f07fd512fc0e1b9cee4b7329fe2c AS agent
RUN apt-get update && \
    apt-get install -y --no-install-recommends libodbc2 unixodbc odbc-postgresql && \
    rm -rf /var/lib/apt/lists/* && \
    install -d -m 0700 -o 10001 -g 10001 /state
COPY --from=binaries /out/ /usr/local/bin/
COPY --chmod=0555 deploy/agent/docker/worker.sh /usr/local/bin/worker
USER 10001:10001
CMD ["worker"]

FROM python:3.12-slim@sha256:804ddf3251a60bbf9c92e73b7566c40428d54d0e79d3428194edf40da6521286 AS control
WORKDIR /app
COPY tools/agent-control/requirements-postgres.txt ./
RUN pip install --no-cache-dir --disable-pip-version-check -r requirements-postgres.txt && \
    install -d -m 0700 -o 10001 -g 10001 /control
COPY tools/agent-control/control.py tools/agent-control/control_center.py tools/agent-control/log_store.py tools/agent-control/update_check.py ./
COPY tools/agent-control/ui/ ./ui/
USER 10001:10001

FROM control AS setup
USER root
RUN install -d -m 0700 -o 10001 -g 10001 /state && openssl version
COPY --from=binaries /out/pipecraft-agent /usr/local/bin/
COPY crates/pipecraft-agent/fixtures/orders/project.flow.json ./
COPY deploy/agent/docker/setup.py ./
USER 10001:10001
CMD ["python", "-B", "setup.py"]

# Neither the worker binary nor the example design is in the control image.
FROM control AS enterprise-control
USER root
COPY tools/agent-control/postgres_ledger.py deploy/agent/docker/enterprise_control.py ./
USER 10001:10001

# No bootstrap code, test design, signing keys or worker binary.
FROM control AS production-control
COPY tools/agent-control/postgres_ledger.py deploy/agent/docker/production_health.py ./
ENV PIPECRAFT_PRODUCTION=1

# One-shot private services. Only the offline signer has a design in its image.
FROM python:3.12-slim@sha256:804ddf3251a60bbf9c92e73b7566c40428d54d0e79d3428194edf40da6521286 AS private-tools
WORKDIR /app
RUN install -d -m 0700 -o 10001 -g 10001 /state /control /console /signer /approver /ci /registry /tls /signed /approved && \
    install -d -m 0755 -o 10001 -g 10001 /pg-init && openssl version
COPY --from=binaries /out/pipecraft-agent /usr/local/bin/
COPY deploy/agent/docker/enterprise_private.py tools/agent-control/private_registry.py ./
USER 10001:10001
ENTRYPOINT ["python", "-B", "enterprise_private.py"]

FROM private-tools AS private-signer
COPY crates/pipecraft-agent/fixtures/orders/project.flow.json ./

# Standalone Private Registry: immutable signed-release store with role-separated mTLS.
# Holds no signing private keys, no control ledger, and no worker binaries.
FROM python:3.12-slim@sha256:804ddf3251a60bbf9c92e73b7566c40428d54d0e79d3428194edf40da6521286 AS registry
WORKDIR /app
RUN install -d -m 0700 -o 10001 -g 10001 /registry /tls
COPY tools/agent-control/private_registry.py deploy/agent/docker/registry_health.py ./
USER 10001:10001
ENTRYPOINT ["python", "-B", "private_registry.py", "--root", "/registry"]
CMD ["serve", "--host", "0.0.0.0", "--port", "9444", "--ca", "/tls/ca.pem", "--cert", "/tls/server.pem", "--key", "/tls/server.key"]
