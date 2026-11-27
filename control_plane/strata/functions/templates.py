"""The function templates: Hello, Query my database via REST, Webhook receiver and Scheduled job,
for Node.js 22 and Python 3.13. Each is one file (index.mjs or lambda_function.py) that Strata zips
and deploys; the person edits it in the dashboard first if they like.

Every template reads its settings from the environment Strata sets: STRATA_URL and STRATA_ANON_KEY
always, and STRATA_SERVICE_ROLE_SECRET (the *name* of a Secrets Manager secret, never the key) only
when an owner turned on the service_role key. The key itself is read from Secrets Manager at run
time, with the AWS SDK the runtime already has.
"""
from __future__ import annotations

RUNTIMES = {
    # runtime: (file name in the zip, handler, label)
    "nodejs22.x": ("index.mjs", "index.handler", "Node.js 22"),
    "python3.13": ("lambda_function.py", "lambda_function.handler", "Python 3.13"),
}

TEMPLATES = {
    "hello": ("Hello", "Answers with a greeting: the smallest function, to see it work."),
    "rest": ("Query my database via REST", "Reads rows from a table as the caller (their JWT), so row-level "
                                            "security applies."),
    "webhook": ("Webhook receiver", "Receives a POST from another service, checks its HMAC signature, "
                                    "answers 200."),
    "scheduled": ("Scheduled job", "Runs on a schedule (EventBridge), e.g. every hour, with the service_role "
                                   "key from Secrets Manager if you turn it on."),
}

_NODE_COMMON = r"""
// A Function URL (or API Gateway) sends the HTTP request as { body, headers, isBase64Encoded };
// the dashboard's Test button sends your JSON payload as it is.
function input(event) {
  if (event && typeof event.body === 'string') {
    const raw = event.isBase64Encoded ? Buffer.from(event.body, 'base64').toString('utf8') : event.body;
    try { return JSON.parse(raw || '{}'); } catch { return { raw }; }
  }
  return event || {};
}
function headers(event) {
  const out = {};
  for (const [k, v] of Object.entries((event && event.headers) || {})) out[k.toLowerCase()] = v;
  return out;
}
function reply(statusCode, data) {
  return { statusCode, headers: { 'content-type': 'application/json' }, body: JSON.stringify(data) };
}
"""

_PY_COMMON = r'''
import base64
import json
import os
import urllib.request


def _input(event):
    """A Function URL (or API Gateway) sends the HTTP request as {body, headers, isBase64Encoded};
    the dashboard's Test button sends your JSON payload as it is."""
    if isinstance(event, dict) and isinstance(event.get("body"), str):
        raw = base64.b64decode(event["body"]).decode() if event.get("isBase64Encoded") else event["body"]
        try:
            return json.loads(raw or "{}")
        except ValueError:
            return {"raw": raw}
    return event or {}


def _headers(event):
    return {str(k).lower(): v for k, v in ((event or {}).get("headers") or {}).items()}


def _reply(status, data):
    return {"statusCode": status, "headers": {"content-type": "application/json"}, "body": json.dumps(data)}
'''

SOURCES = {
    ("hello", "nodejs22.x"): r"""// Hello: the smallest function. Test it with a payload like {"name": "Ada"}.
// It runs in your AWS account as a Lambda function; STRATA_URL is your project's API.
""" + _NODE_COMMON + r"""
export const handler = async (event) => {
  const name = input(event).name || 'world';
  console.log('saying hello to', name);
  return reply(200, { message: `Hello, ${name}!`, project: process.env.STRATA_URL });
};
""",
    ("hello", "python3.13"): r'''"""Hello: the smallest function. Test it with a payload like {"name": "Ada"}.
It runs in your AWS account as a Lambda function; STRATA_URL is your project's API."""
''' + _PY_COMMON + r'''

def handler(event, context):
    name = _input(event).get("name") or "world"
    print("saying hello to", name)
    return _reply(200, {"message": f"Hello, {name}!", "project": os.environ["STRATA_URL"]})
''',
    ("rest", "nodejs22.x"): r"""// Query my database via REST: reads rows from TABLE as the caller.
// Call it with the signed-in user's access token (Authorization: Bearer <JWT>): it's passed through
// to your project's REST API, so row-level security decides what they see. Without one, it reads
// as anon. In Test, put the token in the payload: {"jwt": "<access token>"}.
const TABLE = 'todos'; // change me
""" + _NODE_COMMON + r"""
export const handler = async (event) => {
  const h = headers(event);
  const body = input(event);
  const jwt = h.authorization || (body.jwt ? `Bearer ${body.jwt}` : `Bearer ${process.env.STRATA_ANON_KEY}`);
  const res = await fetch(`${process.env.STRATA_URL}/rest/v1/${TABLE}?select=*&limit=20`, {
    headers: { apikey: process.env.STRATA_ANON_KEY, authorization: jwt },
  });
  const rows = await res.json();
  console.log(`GET /rest/v1/${TABLE}: ${res.status}`);
  return reply(res.status, rows);
};
""",
    ("rest", "python3.13"): r'''"""Query my database via REST: reads rows from TABLE as the caller.
Call it with the signed-in user's access token (Authorization: Bearer <JWT>): it's passed through
to your project's REST API, so row-level security decides what they see. Without one, it reads as
anon. In Test, put the token in the payload: {"jwt": "<access token>"}."""
''' + _PY_COMMON + r'''
TABLE = "todos"  # change me


def handler(event, context):
    h, body = _headers(event), _input(event)
    anon = os.environ["STRATA_ANON_KEY"]
    jwt = h.get("authorization") or ("Bearer " + body["jwt"] if body.get("jwt") else "Bearer " + anon)
    req = urllib.request.Request(f"{os.environ['STRATA_URL']}/rest/v1/{TABLE}?select=*&limit=20",
                                 headers={"apikey": anon, "authorization": jwt})
    try:
        with urllib.request.urlopen(req, timeout=8) as r:
            status, rows = r.status, json.loads(r.read() or b"[]")
    except urllib.error.HTTPError as e:
        status, rows = e.code, json.loads(e.read() or b"{}")
    print(f"GET /rest/v1/{TABLE}: {status}")
    return _reply(status, rows)
''',
    ("webhook", "nodejs22.x"): r"""// Webhook receiver: another service POSTs here (give it the Function URL).
// Set WEBHOOK_SECRET in Settings, Environment: then the request must carry
// X-Signature-256: sha256=<hex HMAC-SHA256 of the body>, as GitHub and Stripe-style senders do.
import { createHmac, timingSafeEqual } from 'node:crypto';
""" + _NODE_COMMON + r"""
export const handler = async (event) => {
  const raw = event && typeof event.body === 'string'
    ? (event.isBase64Encoded ? Buffer.from(event.body, 'base64').toString('utf8') : event.body)
    : JSON.stringify(event || {});
  const secret = process.env.WEBHOOK_SECRET;
  if (secret) {
    const sent = String(headers(event)['x-signature-256'] || '');
    const want = 'sha256=' + createHmac('sha256', secret).update(raw).digest('hex');
    if (sent.length !== want.length || !timingSafeEqual(Buffer.from(sent), Buffer.from(want))) {
      return reply(401, { error: 'bad signature' });
    }
  }
  const body = input(event);
  console.log('webhook received:', body.type || body.action || '(no type)');
  return reply(200, { received: true });
};
""",
    ("webhook", "python3.13"): r'''"""Webhook receiver: another service POSTs here (give it the Function URL).
Set WEBHOOK_SECRET in Settings, Environment: then the request must carry
X-Signature-256: sha256=<hex HMAC-SHA256 of the body>, as GitHub and Stripe-style senders do."""
import hashlib
import hmac
''' + _PY_COMMON + r'''

def handler(event, context):
    if isinstance(event, dict) and isinstance(event.get("body"), str):
        raw = base64.b64decode(event["body"]).decode() if event.get("isBase64Encoded") else event["body"]
    else:
        raw = json.dumps(event or {})
    secret = os.environ.get("WEBHOOK_SECRET")
    if secret:
        sent = str(_headers(event).get("x-signature-256") or "")
        want = "sha256=" + hmac.new(secret.encode(), raw.encode(), hashlib.sha256).hexdigest()
        if not hmac.compare_digest(sent, want):
            return _reply(401, {"error": "bad signature"})
    body = _input(event)
    print("webhook received:", body.get("type") or body.get("action") or "(no type)")
    return _reply(200, {"received": True})
''',
    ("scheduled", "nodejs22.x"): r"""// Scheduled job: EventBridge runs it on the schedule you set (e.g. rate(1 hour)).
// With the service_role key turned on (an owner, in Settings), it's read from Secrets Manager at
// run time (STRATA_SERVICE_ROLE_SECRET is the secret's name, not the key) and bypasses row-level
// security: use it for housekeeping only. Without it, the job reads as anon.
import { SecretsManagerClient, GetSecretValueCommand } from '@aws-sdk/client-secrets-manager';
const TABLE = 'todos'; // change me
let cachedKey;
async function serviceKey() {
  if (!process.env.STRATA_SERVICE_ROLE_SECRET) return process.env.STRATA_ANON_KEY;
  if (!cachedKey) {
    const out = await new SecretsManagerClient({}).send(
      new GetSecretValueCommand({ SecretId: process.env.STRATA_SERVICE_ROLE_SECRET }));
    cachedKey = out.SecretString;
  }
  return cachedKey;
}

export const handler = async () => {
  const key = await serviceKey();
  const res = await fetch(`${process.env.STRATA_URL}/rest/v1/${TABLE}?select=*&limit=1000`, {
    headers: { apikey: key, authorization: `Bearer ${key}` },
  });
  const rows = await res.json();
  console.log(`scheduled job: ${TABLE} has ${Array.isArray(rows) ? rows.length : 0} row(s) (status ${res.status})`);
  return { ok: res.ok, rows: Array.isArray(rows) ? rows.length : 0 };
};
""",
    ("scheduled", "python3.13"): r'''"""Scheduled job: EventBridge runs it on the schedule you set (e.g. rate(1 hour)).
With the service_role key turned on (an owner, in Settings), it's read from Secrets Manager at run
time (STRATA_SERVICE_ROLE_SECRET is the secret's name, not the key) and bypasses row-level security:
use it for housekeeping only. Without it, the job reads as anon."""
import json
import os
import urllib.request

TABLE = "todos"  # change me
_key = None


def _service_key():
    global _key
    name = os.environ.get("STRATA_SERVICE_ROLE_SECRET")
    if not name:
        return os.environ["STRATA_ANON_KEY"]
    if _key is None:
        import boto3

        _key = boto3.client("secretsmanager").get_secret_value(SecretId=name)["SecretString"]
    return _key


def handler(event, context):
    key = _service_key()
    req = urllib.request.Request(f"{os.environ['STRATA_URL']}/rest/v1/{TABLE}?select=*&limit=1000",
                                 headers={"apikey": key, "authorization": "Bearer " + key})
    with urllib.request.urlopen(req, timeout=20) as r:
        rows = json.loads(r.read() or b"[]")
    print(f"scheduled job: {TABLE} has {len(rows)} row(s)")
    return {"ok": True, "rows": len(rows)}
''',
}


def source(template: str, runtime: str) -> str:
    return SOURCES[(template, runtime)]


def catalog() -> list[dict]:
    return [{"id": t, "name": n, "description": d,
             "sources": {rt: SOURCES[(t, rt)] for rt in RUNTIMES}} for t, (n, d) in TEMPLATES.items()]
