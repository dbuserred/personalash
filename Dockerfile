# The control plane: API (`serve`), controller (`controller`) and operational commands, one image.
FROM python:3.13-slim-trixie AS build
WORKDIR /src
COPY pyproject.toml README.md LICENSE ./
COPY control_plane ./control_plane
RUN pip wheel --no-cache-dir --wheel-dir /wheels '.[postgres]'

FROM python:3.13-slim-trixie
# pg_dump / pg_restore for Mercury backups and sealing (a client at least as new as the server).
RUN apt-get update -qq && apt-get install -y -qq --no-install-recommends postgresql-client \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --uid 10001 --create-home --shell /usr/sbin/nologin cp \
    && mkdir -p /data && chown cp /data
COPY --from=build /wheels /wheels
RUN pip install --no-cache-dir /wheels/* && rm -rf /wheels
USER 10001
ENV CP_DATA_DIR=/data PYTHONUNBUFFERED=1 CP_HOST=0.0.0.0 CP_PORT=8080
EXPOSE 8080
HEALTHCHECK --interval=10s --timeout=3s --start-period=20s \
    CMD python -c "import urllib.request,sys; sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:8080/healthz', timeout=2).status == 200 else 1)"
ENTRYPOINT ["python", "-m", "control_plane"]
CMD ["serve"]
