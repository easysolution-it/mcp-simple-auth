FROM python:3.12-slim-bookworm

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1

WORKDIR /app

COPY pyproject.toml README.md LICENSE ./
COPY mcp_simple_auth/ ./mcp_simple_auth/
RUN pip install --no-cache-dir .

RUN mkdir -p /data && chown 10001:10001 /data

USER 10001:10001

EXPOSE 8890
CMD ["mcp-simple-auth"]
