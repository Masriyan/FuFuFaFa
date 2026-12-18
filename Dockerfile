FROM python:3.13-slim AS builder
WORKDIR /build
COPY pyproject.toml README.md LICENSE ./
COPY src ./src
COPY rules ./rules
RUN pip wheel --no-cache-dir --wheel-dir /wheels ".[all]"

FROM python:3.13-slim
RUN apt-get update \
    && apt-get install -y --no-install-recommends git \
    && rm -rf /var/lib/apt/lists/*
COPY --from=builder /wheels /wheels
RUN pip install --no-cache-dir /wheels/* && rm -rf /wheels

ENV PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1
RUN useradd --create-home --uid 10001 fufufafa \
    && mkdir /work && chown fufufafa /work \
    # Mounted repositories belong to another user, which git refuses by default
    && git config --system --add safe.directory '*'
USER fufufafa
WORKDIR /work
ENTRYPOINT ["fufufafa"]
CMD ["--help"]
