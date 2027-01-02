# The Rust executable is built and tested in the builder; runtime image has no
# compiler toolchain and no model credentials.
FROM rust:1.85.1-bookworm@sha256:e51d0265072d2d9d5d320f6a44dde6b9ef13653b035098febd68cce8fa7c0bc4 AS runtime-build
WORKDIR /opt/ares
COPY runtime ./runtime
COPY src/ares_core/normalization_primitives.json ./src/ares_core/normalization_primitives.json
COPY schemas/f01/fixtures ./schemas/f01/fixtures
COPY schemas/f05 ./schemas/f05
COPY schemas/f07 ./schemas/f07
RUN cargo test --locked --manifest-path runtime/Cargo.toml \
    && cargo build --locked --release --manifest-path runtime/Cargo.toml

FROM python:3.12.16-slim-bookworm
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PIP_NO_CACHE_DIR=1 ARES_RUNTIME_BIN=/usr/local/bin/ares-runtime ARES_MULTIMODULE_RUNTIME_BIN=/usr/local/bin/ares-runtime ARES_GRAPH_RUNTIME_BIN=/usr/local/bin/ares-runtime ARES_TEST_LEARNING=1
WORKDIR /opt/ares
COPY --from=runtime-build /opt/ares/runtime/target/release/ares-runtime /usr/local/bin/ares-runtime
COPY pyproject.toml README_IMPLEMENTATION.md LICENSE ./
COPY src ./src
COPY deploy/constraints-smoke.txt ./deploy/constraints-smoke.txt
RUN python -m pip install -c deploy/constraints-smoke.txt setuptools wheel \
    && python -m pip install --no-build-isolation -c deploy/constraints-smoke.txt '.[postgres,nats,temporal,trace,logicore]' \
    && python -m pip check
COPY schemas/f01 ./schemas/f01
COPY schemas/f05 ./schemas/f05
COPY schemas/f07 ./schemas/f07
# Public test fixtures for independent study admission and workflow safety tests.
COPY deploy/trace-public.pem ./deploy/trace-public.pem
COPY .github/workflows/study-live.yml ./.github/workflows/study-live.yml
COPY .github/workflows/k20-gamma-chain-live.yml ./.github/workflows/k20-gamma-chain-live.yml
COPY tests ./tests
COPY scripts/container-check.sh ./scripts/container-check.sh
COPY scripts/ares-ops.py ./scripts/ares-ops.py
COPY scripts/check-cisco-independent-live-artifacts.py ./scripts/check-cisco-independent-live-artifacts.py
COPY scripts/stand-dashboard.sh ./scripts/stand-dashboard.sh
RUN install -d -m 0700 -o 65532 -g 65532 /var/lib/ares
USER 65532:65532
CMD ["sh", "/opt/ares/scripts/container-check.sh"]
