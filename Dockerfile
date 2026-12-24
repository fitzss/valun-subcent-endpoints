# syntax=docker/dockerfile:1
FROM python:3.12-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
WORKDIR /app
RUN --mount=type=bind,target=/build \
    if ls /build/wheels/valun_core-1.2.1-*.whl >/dev/null 2>&1; then \
        python -B -m pip install --no-cache-dir --no-index --find-links=/build/wheels valun-core==1.2.1; \
    else python -B -m pip install --no-cache-dir valun-core==1.2.1; fi
RUN useradd --system --user-group --create-home valun && install -d -m 0700 -o valun -g valun /data
COPY server/ server/
COPY starter/ starter/
COPY SKILL.md SKILL.md
USER valun
EXPOSE 8080
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 CMD python -B -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8080/healthz', timeout=3)"
CMD ["python", "-B", "-m", "server.app", "--host", "0.0.0.0", "--port", "8080", "--db", "/data/valun_subcent.db"]
