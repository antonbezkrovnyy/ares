FROM python:3.12.16-slim-bookworm
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PIP_NO_CACHE_DIR=1
WORKDIR /opt/ares
COPY pyproject.toml README_IMPLEMENTATION.md LICENSE ./
COPY src ./src
COPY deploy/constraints-smoke.txt ./deploy/constraints-smoke.txt
RUN python -m pip install -c deploy/constraints-smoke.txt setuptools wheel \
    && python -m pip install --no-build-isolation -c deploy/constraints-smoke.txt '.[postgres,nats,temporal]' \
    && python -m pip check
COPY schemas/f01 ./schemas/f01
COPY schemas/f05 ./schemas/f05
COPY tests ./tests
COPY scripts/container-check.sh ./scripts/container-check.sh
USER 65532:65532
CMD ["sh", "/opt/ares/scripts/container-check.sh"]
