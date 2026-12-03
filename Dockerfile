# The control plane: API (`serve`), controller (`controller`) and operational commands, one image.
# The base image by tag (for reading) and by its multi-arch index digest (what is pulled: the image we
# sign is built from exactly this). Renovate moves the digest (pinDigests), two weeks after a push.
# Python 3.13.18, Debian trixie, pushed 2026-11-07.
FROM python:3.13-slim-trixie@sha256:e48f59cdba69a3cbd9ed2cf0f348d90d45a8d350d98134cf1070bc106ee9ed90 AS build
WORKDIR /src
COPY pyproject.toml README.md LICENSE ./
COPY control_plane ./control_plane
RUN pip wheel --no-cache-dir --wheel-dir /wheels '.[postgres,datasets,dbt,valkey]'

FROM python:3.13-slim-trixie@sha256:e48f59cdba69a3cbd9ed2cf0f348d90d45a8d350d98134cf1070bc106ee9ed90
# pg_dump / pg_restore for Mercury backups and sealing (a client at least as new as the server).
# Debian's security updates are applied on every build, so a fixed CVE in the base image's
# packages doesn't wait for the next base-image release.
RUN apt-get update -qq && apt-get upgrade -y -qq \
    && apt-get install -y -qq --no-install-recommends postgresql-client \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --uid 10001 --create-home --shell /usr/sbin/nologin cp \
    && mkdir -p /data && chown cp /data
COPY --from=build /wheels /wheels
# pip (and the setuptools some base images carry) only installs the wheels; the running service
# never uses them, and their vendored libraries (urllib3, msgpack) were most of the image's CVEs.
RUN pip install --no-cache-dir /wheels/* && rm -rf /wheels \
    && python -m pip uninstall -y -q setuptools pip 2>/dev/null; python -c "import control_plane.app"
# DuckDB's tpch (dbgen) and tpcds (dsdgen) extensions for `datasets build`, installed now so nothing is
# downloaded at run time. Only the dataset generator loads them: analytics sessions load no extension
# (autoload and autoinstall off, external access off and locked; docs/strata.md).
ENV CP_DUCKDB_EXTENSION_DIR=/opt/duckdb/extensions
RUN python -c "import duckdb, os; c = duckdb.connect(config={'extension_directory': os.environ['CP_DUCKDB_EXTENSION_DIR']}); \
[c.install_extension(e) for e in ('tpch', 'tpcds')]; [c.load_extension(e) for e in ('tpch', 'tpcds')]" \
    && python -c "import pyiceberg.catalog.sql, pyarrow.fs" \
    && python -c "import dbt.cli.main, dbt.adapters.postgres"
# dbt runs (strata/dbt/sandbox.py) use util-linux's `unshare` for user, network, mount and PID
# namespaces where the runtime allows them (CP_DBT_SANDBOX=auto falls back to plain processes).
USER 10001
ENV CP_DATA_DIR=/data PYTHONUNBUFFERED=1 CP_HOST=0.0.0.0 CP_PORT=8080
EXPOSE 8080
HEALTHCHECK --interval=10s --timeout=3s --start-period=20s \
    CMD python -c "import urllib.request,sys; sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:8080/healthz', timeout=2).status == 200 else 1)"
ENTRYPOINT ["python", "-m", "control_plane"]
CMD ["serve"]
