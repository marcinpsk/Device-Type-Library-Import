FROM python:3.15-slim

# Install system dependencies
# git is required for GitPython/cloning the repo
# upgrade picks up security fixes that are newer than the base image
# pip is not used at runtime, and its bundled packages show up in vulnerability scans
RUN apt-get update && apt-get upgrade -y \
    && apt-get install -y --no-install-recommends git ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && python -m pip uninstall -y --root-user-action=ignore pip

WORKDIR /app

# Enable bytecode compilation
ENV UV_COMPILE_BYTECODE=1

# Copy dependency files
COPY pyproject.toml uv.lock ./

# Install dependencies
# --frozen: use uv.lock
# --no-dev: do not install dev dependencies (tests)
# --no-install-project: we are not installing this as a package, just scripts
# uv is mounted for this step only, so it is not in the image
RUN --mount=from=ghcr.io/astral-sh/uv:latest,source=/uv,target=/bin/uv \
    uv sync --frozen --no-dev --no-install-project

# Add virtual environment to PATH
ENV PATH="/app/.venv/bin:$PATH"

# Copy source code
COPY *.py ./

COPY core/ core/

COPY docker-entrypoint.sh /usr/local/bin/

# repo/ is pre-created so a volume mounted there inherits appuser ownership instead of root
RUN mkdir -p /app/repo && useradd -m -u 1000 appuser && chown -R appuser:appuser /app
USER appuser

# The entrypoint sends flags to the importer and runs anything else as a command.
# venv is already on PATH, no need for `uv run` overhead.
ENTRYPOINT ["docker-entrypoint.sh"]
CMD []
