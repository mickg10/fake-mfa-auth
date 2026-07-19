# fake-mfa-auth -- NOT FOR PRODUCTION USE
# Uses the official uv image so the container runs the app exactly like `make run`.
FROM ghcr.io/astral-sh/uv:python3.12-bookworm-slim

WORKDIR /app

# Resolve the (empty) runtime environment first so it layer-caches.
COPY pyproject.toml ./
RUN uv sync --no-dev

COPY fake_mfa_server.py ./

ENV MFA_HOST=0.0.0.0 \
    MFA_PORT=8000

# DB uses the code default /var/lib/mfa_vault.db; persist /var/lib via a volume.
VOLUME ["/var/lib"]
EXPOSE 8000

CMD ["uv", "run", "python", "fake_mfa_server.py"]
