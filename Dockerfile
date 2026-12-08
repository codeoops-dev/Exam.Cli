# syntax=docker/dockerfile:1

FROM rust:1-bookworm AS builder

WORKDIR /src

# Copy workspace manifests and source
COPY Cargo.toml Cargo.lock* ./
COPY crates ./crates

# Build all three binaries in release mode
ARG EXAM_OFFICIAL_BUILD_ID="OFFICIAL-DOCKER-BUILD"
ENV EXAM_OFFICIAL_BUILD_ID=${EXAM_OFFICIAL_BUILD_ID}

RUN cargo build --release --workspace --bins

FROM debian:bookworm-slim AS runtime

RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates \
    && rm -rf /var/lib/apt/lists/*

COPY --from=builder /src/target/release/exam-admin /usr/local/bin/exam-admin
COPY --from=builder /src/target/release/exam-cli /usr/local/bin/exam-cli
COPY --from=builder /src/target/release/exam-service /usr/local/bin/exam-service

LABEL org.opencontainers.image.source="https://github.com/codeoops-dev/Exam.Cli"
LABEL org.opencontainers.image.description="Exam.Cli organizer console & cross-platform offline exam runner"
LABEL org.opencontainers.image.licenses="MIT"

ENTRYPOINT ["exam-admin"]
