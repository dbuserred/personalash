from __future__ import annotations

import os
from dataclasses import dataclass, field


def _bool(v: str) -> bool:
    return v.lower() not in ("0", "false", "no", "")


def _ca_b64(value: str) -> str:
    """A PEM given base64-encoded (CP_STRATA_CACHE_CA_B64: one line, for a Helm value), or ""."""
    import base64
    import binascii

    try:
        pem = base64.b64decode(value.strip(), validate=True).decode("ascii") if value.strip() else ""
    except (binascii.Error, UnicodeDecodeError):
        return ""
    return pem if pem.startswith("-----BEGIN CERTIFICATE-----") else ""


def _read_optional(path: str) -> str:
    """A small file's text (a CA certificate), or "" when unset or unreadable."""
    if not path:
        return ""
    try:
        with open(path, encoding="utf-8") as f:
            return f.read(64 * 1024)
    except OSError:
        return ""


@dataclass(frozen=True)
class Settings:
    database_url: str = field(default="sqlite:///./control_plane.db", repr=False)
    # Which deployment this is: "staging", "rehearsal", "development"... or "production". Only
    # destructive operator tools read it (python -m control_plane wipe-projects refuses unless it
    # names a non-production environment). Unset: unknown, treated as possibly production.
    environment: str = ""
    # Bootstrap credential for platform operators (creates tenants, grants operator access).
    admin_token: str = field(default="", repr=False)
    # The region this regional control plane serves, and the regions it knows about.
    region: str = "us-east-1"
    regions: tuple[str, ...] = ("us-east-1", "us-west-2")
    # Seconds between background controller passes; 0 disables the loop (tests drive it).
    controller_interval: float = 1.0
    # The controller's express lane (controller.EXPRESS: database wakes) checks for new work this
    # often, in its own thread, apart from the pass. 0 = off (wakes then wait for the next pass).
    express_interval_s: float = 0.2
    max_attempts: int = 5
    backoff_base: float = 1.0
    auto_migrate: bool = True
    # Local storage for DuckDB sessions and backup artifacts.
    data_dir: str = "./data"
    # Real Postgres for the Mercury engine, e.g. postgresql://postgres@localhost:5432/postgres.
    # Unset: Mercury runs against an in-memory simulation.
    mercury_admin_url: str = field(default="", repr=False)
    # The host:port customers connect to, when it differs from the admin URL's (a load balancer or
    # proxy in front of Postgres, or a port published from a container). Unset: the admin URL's.
    mercury_public_address: str = ""
    # The control plane's external base URL, for links it sends (email verification). Unset: the
    # URL the request arrived on.
    public_url: str = ""
    # Proxies whose X-Forwarded-For is believed (e.g. the VPC CIDR behind an ALB); see clientip.py.
    trusted_proxy_cidrs: str = ""
    # CloudFront's secret origin header value (X-Origin-Verify, from the deployment's secret). A
    # request from a trusted proxy that carries it came through our CloudFront distribution, so its
    # CloudFront-Viewer-Address header is the client's address; see clientip.py.
    origin_secret: str = field(default="", repr=False)
    # Key for encryption at rest (secrets, signing keys, backups). Fernet key, urlsafe base64.
    master_key: str = field(default="", repr=False)
    idempotency_ttl_hours: float = 24.0
    # Shared capacity in compute units per region, and the share held back for recovery.
    capacity_units: int = 1000
    recovery_reserve: float = 0.1
    # Management API rate limits per tenant and region (LIM-01).
    read_burst: int = 250
    read_refill: float = 25.0
    change_burst: int = 200
    change_refill: float = 10.0
    clock_skew_s: int = 300
    token_ttl_s: int = 300
    # How long a compute admission reserves allowance for before it is renewed.
    admission_window_s: int = 900
    # ---- Phase 1: regional recovery (HA-05, REC-01) ----
    # The recovery region's store for this region's Tier 0 records (synchronous) and Tier 1/2
    # records (shipped). Unset: no recovery pair, and the published availability says so.
    replica_url: str = field(default="", repr=False)
    recovery_region: str = ""
    # A standby control plane runs in the recovery region against the replica store. It serves
    # nothing until promoted.
    standby: bool = False
    # Which region's control plane is the writer (defaults to this region).
    writer_region: str = ""
    directory_url: str = field(default="", repr=False)
    # Cells in this region (HA-07): tenants are assigned to one; a controller serves its cells.
    cells: tuple[str, ...] = ("cell-1",)
    max_tenants_per_cell: int = 1000
    # Free organizations (tenants on a plan that isn't paid) one account may have created and still
    # hold (limits.check_free_orgs; docs/strata.md, "Plans and limits"). 0 = no cap.
    max_free_orgs_per_account: int = 4
    # ---- public free tier ----
    # Alert delivery (OBS-04). Email goes through this SMTP relay; unset, email channels report
    # that delivery is not configured. Webhooks must be https to public addresses unless
    # allow_private_webhooks is set (local development and tests).
    smtp_host: str = ""
    smtp_port: int = 25
    smtp_from: str = "alerts@control-plane.invalid"
    smtp_tls: str = "auto"  # required | auto | off (see control_plane/mail.py)
    # What the relay does with mail (control_plane/mail.py): capture (caught for testing, never
    # delivered), relay or direct (delivered); unset: delivered when smtp_host is set. The console
    # says so on the pages that send email.
    mail_mode: str = ""
    # Emails a Strata project's end-user auth may send a day (confirmation links, magic links and
    # codes, to any address): a cap against using a project to send mail in bulk.
    strata_project_emails_per_day: int = 1000
    allow_private_webhooks: bool = False
    # Strata (the developer product, control_plane/strata): when no mail relay is configured,
    # show the email-confirmation link in the sign-up reply instead. For demos and local
    # development only: it means anyone can sign up with any address.
    strata_show_links: bool = False
    # Inactive Free projects are paused (control_plane/strata/inactivity.py): a Strata project in a
    # Free organization with no activity for warn_days gets a warning email, is paused at pause_days
    # (a durable project.pause operation, after a backup kept for download), can be restored within
    # restore_days of the pause, and is reminded reminder_days before that deadline. Activity is
    # written at most every activity_write_every_s per project and process; the scan runs this often.
    strata_inactive_warn_days: float = 7.0
    strata_inactive_pause_days: float = 10.0
    strata_paused_restore_days: float = 365.0
    strata_paused_reminder_days: float = 30.0
    strata_activity_write_every_s: float = 300.0
    strata_inactivity_scan_every_s: float = 600.0
    # Strata's shared sample datasets (control_plane/strata/datasets.py): the region-local mirror of
    # the dataset catalog that `python -m control_plane datasets sync` writes. Default: <data_dir>/datasets.
    strata_datasets_dir: str = ""
    # Strata's AI assistant (control_plane/strata/assistant.py): an Anthropic API key, from the
    # deployment's secret. Unset, the assistant is off.
    anthropic_api_key: str = field(default="", repr=False)
    strata_assistant_model: str = "claude-opus-5-5"
    notification_target_s: int = 60
    # OTLP log export (telemetry.py): how long it keeps looking for log entries that committed after
    # a newer one had already been exported.
    telemetry_log_settle_s: int = 30
    # Git-provider sign-in (TEN-02): a GitHub OAuth app. The URLs point at GitHub by default and
    # can point at GitHub Enterprise.
    github_client_id: str = ""
    github_client_secret: str = field(default="", repr=False)
    github_oauth_url: str = "https://github.com"
    github_api_url: str = "https://api.github.com"
    # Strata's GitHub integration (control_plane/strata/github): a GitHub App that projects connect a
    # repository to. The private key and the webhook secret come from the deployment's secret and
    # are never logged. For one app that does both, CP_GITHUB_CLIENT_ID/SECRET are the app's own
    # client ID and secret. The URLs above are operator configuration only (GitHub Enterprise);
    # github_allow_private lets them be a private address (an internal GitHub Enterprise Server).
    github_app_id: str = ""
    github_app_slug: str = ""
    github_app_private_key: str = field(default="", repr=False)
    github_webhook_secret: str = field(default="", repr=False)
    github_allow_private: bool = False
    # Strata transformations (control_plane/strata/dbt): the Python that has dbt-core and
    # dbt-postgres (the `dbt` extra; default: this one), how runs are isolated ("auto": user, network,
    # mount and PID namespaces when the kernel allows them, else separate processes with limits;
    # "namespace": namespaces or refuse; "process": no namespaces), where each run's temporary
    # directory goes (default: the system's), and a run's wall-clock limit per command.
    dbt_python: str = ""
    dbt_sandbox: str = "auto"
    dbt_work_dir: str = ""
    dbt_timeout_s: int = 900
    # "Continue with Google" for Strata console accounts (strata/oauth/console.py); hidden when unset.
    google_client_id: str = ""
    google_client_secret: str = field(default="", repr=False)
    # Strata's Vercel integration (control_plane/strata/vercel): the integration's client ID, client
    # secret (from the deployment's secret, never logged; it also signs Vercel's webhooks) and URL
    # slug. Unset, the integration is hidden.
    vercel_client_id: str = ""
    vercel_client_secret: str = field(default="", repr=False)
    vercel_integration_slug: str = ""
    # Strata's AWS integration (control_plane/strata/aws): the API pods' own AWS identity (an IRSA
    # role that may only assume roles named StrataAccess-*), which customers' roles trust. Unset,
    # the integration is off. Partitions other than `aws` (aws-us-gov, aws-cn) are an operator's
    # choice only. aws_sts_region: where STS is called (default: this region if it is an AWS one).
    aws_trust_principal_arn: str = ""
    aws_partitions: tuple[str, ...] = ("aws",)
    aws_sts_region: str = ""
    # Strata phone sign-in through the operator's own AWS SNS (projects without their own SMS
    # provider credentials or AWS role). Unset: off.
    strata_sms_sns_region: str = ""
    # A project's direct Postgres connection (strata/pipelines/endpoint.py). Unset mode: off.
    #   "pooler": through PgBouncer (CloudNativePG Poolers named in pg_endpoint_poolers, in
    #             pg_endpoint_namespace), whose per-project allow-list the controller writes;
    #   "direct": straight to the engine (local development, kind and tests): the same roles and
    #             grants, the allow-list rendered to <data_dir>/pg-endpoint/pg_hba.conf only.
    # Hosts and ports are what customers are told: the transaction pooler and the session pooler.
    pg_endpoint_mode: str = ""
    pg_endpoint_host: str = ""
    pg_endpoint_port: int = 5432
    pg_endpoint_session_host: str = ""
    pg_endpoint_session_port: int = 5432
    pg_endpoint_poolers: tuple[str, ...] = ("engine-pooler-tx", "engine-pooler-session")
    pg_endpoint_namespace: str = "cp"
    # The read-only string (opt-in; deploy.sh CP_PG_READ_POOLER): the read pooler's address (a
    # PgBouncer Pooler of type ro: this region's replicas). Unset: no read string is offered, and
    # the other two never change.
    pg_endpoint_read_host: str = ""
    pg_endpoint_read_port: int = 5432
    # What the strings say about the poolers' certificate (pooler mode). "require" (the default):
    # encrypted, server not verified (CloudNativePG's own CA, which customers don't have). An
    # operator who gave the poolers a certificate from a public CA for pg_endpoint_host
    # (deploy/aws/README.md, "Certificates") sets "verify-full". TM-PGEP-3.
    pg_endpoint_sslmode: str = "require"
    # ---- Strata Cache (control_plane/strata/cache; docs/strata.md, "Cache") --------------------------
    # CP_STRATA_CACHE=on offers a per-project Redis-compatible cache (Valkey). Its own cluster
    # (CP_STRATA_CACHE_URL, the `cp-admin` ACL user's CP_STRATA_CACHE_PASSWORD), never the platform's
    # internal Valkey (valkey_url below). On without a URL: an in-process stand-in (development, tests).
    # The TLS proxy's public address (CP_STRATA_CACHE_HOST/PORT) offers direct Redis-protocol access;
    # unset, only the HTTP API. CP_STRATA_CACHE_CA_FILE (or CP_STRATA_CACHE_CA_B64, the same PEM
    # base64-encoded): the CA that signed the proxy's certificate, shown to customers so their
    # clients can verify it (public, not a secret).
    strata_cache: bool = False
    strata_cache_url: str = field(default="", repr=False)
    strata_cache_password: str = field(default="", repr=False)
    strata_cache_host: str = ""
    strata_cache_port: int = 6380
    strata_cache_ca: str = ""
    strata_cache_meter_every_s: float = 30.0
    # The most any request body may be, app-wide (control_plane/bodylimit.py; routes that need more,
    # Storage's uploads, say so there). CP_MAX_BODY_BYTES.
    max_body_bytes: int = 16 * 1024 ** 2
    # ---- end Strata Cache ---------------------------------------------------------------------------
    # Pipelines may write to a directory on this server (destination kind `local`): development,
    # kind and tests only. Unset: off.
    pipelines_local_dir: str = ""
    session_token_ttl_s: int = 12 * 3600
    # Encryption in transit (CMP-01): the API serves TLS when given a certificate and key, and
    # every Postgres connection (metadata, replica, directory, Mercury) can be required to use TLS.
    tls_cert_file: str = ""
    tls_key_file: str = ""
    require_db_tls: bool = False
    host: str = "0.0.0.0"
    port: int = 8080
    # Scale: sweeps whose work is periodic (backups, journaling, retention, per-tenant allowance
    # rebalancing and cap alerts, the full gateway sync) run at most this often rather than on every
    # controller pass. 0 = every pass (tests).
    sweep_every_s: float = 30.0
    # Backups, point-in-time restore and retention read every branch of the fleet; they are due
    # hours apart, so they run this often rather than every sweep (0 = with every sweep).
    backup_sweep_every_s: float = 300.0
    # At most this many automatic backups start per sweep, the longest-waiting first.
    backup_max_per_sweep: int = 2000
    # The gateway sync reads only endpoints changed lately; every this often it reads them all.
    gateway_full_sync_every_s: float = 600.0
    workers: int = 1  # API processes
    # An API process without a controller flushes its SLI counters this often (0 = only at exit).
    flush_interval_s: float = 10.0
    db_pool_size: int = 20
    db_max_overflow: int = 30
    # Running compute is metered at most this often (usage between is metered at the next read, so
    # nothing is lost; it only sets the granularity). 0 = every pass.
    meter_every_s: float = 60.0
    # API-01: requests from these networks arrive through the private endpoint.
    private_networks: tuple[str, ...] = ()
    # CMP-02: how often each tenant's customer-managed key is checked with its key service. Detection
    # is part of the published cutoff bound (10 minutes), so this must stay well under it.
    key_check_interval_s: float = 60.0
    # Operator metrics (GET /metrics, Prometheus format) need this bearer token; unset, there are none.
    metrics_token: str = field(default="", repr=False)
    # Data-plane callers (log shippers, the connection layer's activity and egress reports) use this
    # token, which grants nothing else. Unset: the admin token is accepted there (development only).
    dataplane_token: str = field(default="", repr=False)
    # Anonymous endpoints (sign-up, token exchange, sign-in, verification): requests per client
    # address, per API process (or per region, with valkey_url below).
    anon_burst: int = 30
    anon_refill: float = 1.0
    # Limits and caches shared by every API process of the region (control_plane/shared.py): the
    # management API's buckets, per-address limits, Teradata and Enterprise MCP slots, the terminal's,
    # AWS's and the assistant's caps, the Enterprise MCP tool list. A Valkey (or Redis) URL:
    # redis://host:6379/0, or rediss:// for TLS (ElastiCache in transit). The AUTH token goes in
    # CP_VALKEY_TOKEN, from the deployment's secret, not in the URL. Unset: each process keeps its
    # own, as in local development and tests. Unreachable: each process falls back to its own.
    valkey_url: str = field(default="", repr=False)
    valkey_token: str = field(default="", repr=False)
    extra: dict = field(default_factory=dict)

    @classmethod
    def from_env(cls) -> "Settings":
        e = os.environ.get
        regions = tuple(r.strip() for r in e("CP_REGIONS", ",".join(cls.regions)).split(",") if r.strip())
        return cls(
            database_url=e("CP_DATABASE_URL", cls.database_url),
            environment=e("CP_ENVIRONMENT", "").strip(),
            admin_token=e("CP_ADMIN_TOKEN", ""),
            region=e("CP_REGION", cls.region),
            regions=regions,
            controller_interval=float(e("CP_CONTROLLER_INTERVAL", cls.controller_interval)),
            express_interval_s=float(e("CP_EXPRESS_INTERVAL_S", cls.express_interval_s)),
            max_attempts=int(e("CP_MAX_ATTEMPTS", cls.max_attempts)),
            backoff_base=float(e("CP_BACKOFF_BASE", cls.backoff_base)),
            auto_migrate=_bool(e("CP_AUTO_MIGRATE", "1")),
            data_dir=e("CP_DATA_DIR", cls.data_dir),
            mercury_admin_url=e("CP_MERCURY_ADMIN_URL", ""),
            mercury_public_address=e("CP_MERCURY_PUBLIC_ADDRESS", ""),
            public_url=e("CP_PUBLIC_URL", "").rstrip("/"),
            trusted_proxy_cidrs=e("CP_TRUSTED_PROXY_CIDRS", ""),
            origin_secret=e("CP_ORIGIN_SECRET", "").strip(),
            master_key=e("CP_MASTER_KEY", ""),
            capacity_units=int(e("CP_CAPACITY_UNITS", cls.capacity_units)),
            replica_url=e("CP_REPLICA_URL", ""),
            recovery_region=e("CP_RECOVERY_REGION", ""),
            standby=_bool(e("CP_STANDBY", "0")),
            writer_region=e("CP_WRITER_REGION", ""),
            directory_url=e("CP_DIRECTORY_URL", ""),
            cells=tuple(c.strip() for c in e("CP_CELLS", "cell-1").split(",") if c.strip()),
            max_tenants_per_cell=int(e("CP_MAX_TENANTS_PER_CELL", str(cls.max_tenants_per_cell))),
            max_free_orgs_per_account=int(e("CP_MAX_FREE_ORGS_PER_ACCOUNT", str(cls.max_free_orgs_per_account))),
            smtp_host=e("CP_SMTP_HOST", ""),
            smtp_port=int(e("CP_SMTP_PORT", "25")),
            smtp_from=e("CP_SMTP_FROM", cls.smtp_from),
            smtp_tls=e("CP_SMTP_TLS", cls.smtp_tls),
            mail_mode=e("CP_MAIL_MODE", "").strip().lower(),
            strata_project_emails_per_day=int(e("CP_STRATA_PROJECT_EMAILS_PER_DAY",
                                                str(cls.strata_project_emails_per_day))),
            allow_private_webhooks=_bool(e("CP_ALLOW_PRIVATE_WEBHOOKS", "0")),
            telemetry_log_settle_s=int(e("CP_TELEMETRY_LOG_SETTLE_S", str(cls.telemetry_log_settle_s))),
            strata_show_links=_bool(e("CP_STRATA_SHOW_LINKS", "0")),
            strata_inactive_warn_days=float(e("CP_STRATA_INACTIVE_WARN_DAYS", str(cls.strata_inactive_warn_days))),
            strata_inactive_pause_days=float(e("CP_STRATA_INACTIVE_PAUSE_DAYS", str(cls.strata_inactive_pause_days))),
            strata_paused_restore_days=float(e("CP_STRATA_PAUSED_RESTORE_DAYS", str(cls.strata_paused_restore_days))),
            strata_paused_reminder_days=float(e("CP_STRATA_PAUSED_REMINDER_DAYS",
                                                str(cls.strata_paused_reminder_days))),
            strata_activity_write_every_s=float(e("CP_STRATA_ACTIVITY_WRITE_EVERY_S",
                                                  str(cls.strata_activity_write_every_s))),
            strata_inactivity_scan_every_s=float(e("CP_STRATA_INACTIVITY_SCAN_EVERY_S",
                                                   str(cls.strata_inactivity_scan_every_s))),
            strata_datasets_dir=e("CP_STRATA_DATASETS_DIR", ""),
            anthropic_api_key=e("ANTHROPIC_API_KEY", "").strip(),  # a stray newline breaks the header
            strata_assistant_model=e("CP_STRATA_ASSISTANT_MODEL", cls.strata_assistant_model),
            github_client_id=e("CP_GITHUB_CLIENT_ID", ""),
            github_client_secret=e("CP_GITHUB_CLIENT_SECRET", ""),
            github_oauth_url=e("CP_GITHUB_OAUTH_URL", cls.github_oauth_url),
            github_api_url=e("CP_GITHUB_API_URL", cls.github_api_url),
            github_app_id=e("CP_GITHUB_APP_ID", "").strip(),
            github_app_slug=e("CP_GITHUB_APP_SLUG", "").strip(),
            # A PEM in an environment variable often arrives with literal "\n"s.
            github_app_private_key=e("CP_GITHUB_APP_PRIVATE_KEY", "").replace("\\n", "\n").strip(),
            github_webhook_secret=e("CP_GITHUB_WEBHOOK_SECRET", "").strip(),
            github_allow_private=_bool(e("CP_GITHUB_ALLOW_PRIVATE", "0")),
            dbt_python=e("CP_DBT_PYTHON", "").strip(),
            dbt_sandbox=e("CP_DBT_SANDBOX", "auto").strip().lower() or "auto",
            dbt_work_dir=e("CP_DBT_WORK_DIR", "").strip(),
            dbt_timeout_s=int(e("CP_DBT_TIMEOUT_S", "900") or 900),
            google_client_id=e("CP_GOOGLE_CLIENT_ID", "").strip(),
            google_client_secret=e("CP_GOOGLE_CLIENT_SECRET", "").strip(),
            vercel_client_id=e("CP_VERCEL_CLIENT_ID", "").strip(),
            vercel_client_secret=e("CP_VERCEL_CLIENT_SECRET", "").strip(),
            vercel_integration_slug=e("CP_VERCEL_INTEGRATION_SLUG", "").strip(),
            aws_trust_principal_arn=e("CP_AWS_TRUST_PRINCIPAL_ARN", "").strip(),
            aws_partitions=tuple(p.strip() for p in e("CP_AWS_PARTITIONS", "aws").split(",") if p.strip()) or ("aws",),
            aws_sts_region=e("CP_AWS_STS_REGION", "").strip(),
            strata_sms_sns_region=e("CP_STRATA_SMS_SNS_REGION", "").strip(),
            pg_endpoint_mode=e("CP_PG_ENDPOINT_MODE", "").strip().lower(),
            pg_endpoint_host=e("CP_PG_ENDPOINT_HOST", "").strip(),
            pg_endpoint_port=int(e("CP_PG_ENDPOINT_PORT", "5432")),
            pg_endpoint_session_host=e("CP_PG_ENDPOINT_SESSION_HOST", "").strip(),
            pg_endpoint_session_port=int(e("CP_PG_ENDPOINT_SESSION_PORT", "5432")),
            pg_endpoint_poolers=tuple(p.strip() for p in e("CP_PG_ENDPOINT_POOLERS",
                                                          "engine-pooler-tx,engine-pooler-session").split(",")
                                      if p.strip()),
            pg_endpoint_namespace=e("CP_PG_ENDPOINT_NAMESPACE", "cp").strip(),
            pg_endpoint_read_host=e("CP_PG_ENDPOINT_READ_HOST", "").strip(),
            pg_endpoint_read_port=int(e("CP_PG_ENDPOINT_READ_PORT", "5432")),
            pg_endpoint_sslmode=(e("CP_PG_ENDPOINT_SSLMODE", "require").strip().lower()
                                 if e("CP_PG_ENDPOINT_SSLMODE", "require").strip().lower()
                                 in ("require", "verify-ca", "verify-full") else "require"),
            # Strata Cache (on|off; 1/true/yes also mean on)
            strata_cache=e("CP_STRATA_CACHE", "off").strip().lower() in ("on", "1", "true", "yes"),
            strata_cache_url=e("CP_STRATA_CACHE_URL", "").strip(),
            strata_cache_password=e("CP_STRATA_CACHE_PASSWORD", "").strip(),
            strata_cache_host=e("CP_STRATA_CACHE_HOST", "").strip(),
            strata_cache_port=int(e("CP_STRATA_CACHE_PORT", "6380")),
            strata_cache_ca=(_read_optional(e("CP_STRATA_CACHE_CA_FILE", "").strip())
                             or _ca_b64(e("CP_STRATA_CACHE_CA_B64", ""))),
            strata_cache_meter_every_s=float(e("CP_STRATA_CACHE_METER_EVERY_S", "30")),
            max_body_bytes=int(e("CP_MAX_BODY_BYTES", str(16 * 1024 ** 2))),
            pipelines_local_dir=e("CP_PIPELINES_LOCAL_DIR", "").strip(),
            tls_cert_file=e("CP_TLS_CERT", ""),
            tls_key_file=e("CP_TLS_KEY", ""),
            require_db_tls=_bool(e("CP_REQUIRE_DB_TLS", "0")),
            host=e("CP_HOST", cls.host),
            port=int(e("CP_PORT", str(cls.port))),
            sweep_every_s=float(e("CP_SWEEP_EVERY_S", "30")),
            backup_sweep_every_s=float(e("CP_BACKUP_SWEEP_EVERY_S", "300")),
            backup_max_per_sweep=int(e("CP_BACKUP_MAX_PER_SWEEP", "2000")),
            gateway_full_sync_every_s=float(e("CP_GATEWAY_FULL_SYNC_EVERY_S", "600")),
            workers=int(e("CP_WORKERS", "1")),
            flush_interval_s=float(e("CP_FLUSH_INTERVAL_S", "10")),
            db_pool_size=int(e("CP_DB_POOL_SIZE", "20")),
            db_max_overflow=int(e("CP_DB_MAX_OVERFLOW", "30")),
            meter_every_s=float(e("CP_METER_EVERY_S", "60")),
            key_check_interval_s=float(e("CP_KEY_CHECK_INTERVAL_S", "60")),
            metrics_token=e("CP_METRICS_TOKEN", ""),
            dataplane_token=e("CP_DATAPLANE_TOKEN", ""),
            anon_burst=int(e("CP_ANON_BURST", str(cls.anon_burst))),
            anon_refill=float(e("CP_ANON_REFILL", str(cls.anon_refill))),
            valkey_url=e("CP_VALKEY_URL", "").strip(),
            valkey_token=e("CP_VALKEY_TOKEN", "").strip(),
            private_networks=tuple(n.strip() for n in e("CP_PRIVATE_NETWORKS", "").split(",") if n.strip()),
        )
