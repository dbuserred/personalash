"""/v1/iam: sign in to the platform API with an AWS IAM identity, and the action catalog.

The same exchange as /strata/v1/iam (strata/iam/routes.py); the token works for both APIs.
"""
from __future__ import annotations

from fastapi import APIRouter, Request
from pydantic import BaseModel, Field

from ..api.deps import DB
from . import catalog, federation

router = APIRouter(prefix="/v1/iam", tags=["iam"])


class NonceIn(BaseModel):
    org_id: str = Field(min_length=1, max_length=32)


class LoginIn(BaseModel):
    org_id: str = Field(min_length=1, max_length=32)
    method: str = Field(default="POST", max_length=8)
    url: str = Field(max_length=300)
    headers: dict = Field(default_factory=dict)
    body: str = Field(default="", max_length=2048)   # base64
    ttl_s: int | None = Field(default=None, ge=60, le=3600)


def nonce(body: NonceIn, db) -> dict:
    return federation.new_nonce(db, body.org_id)


def login(body: LoginIn, request: Request, db) -> dict:
    return federation.login(db, body.org_id, body.method, body.url, body.headers, body.body,
                            source_ip=getattr(request.state, "client_ip", None), ttl_s=body.ttl_s,
                            request_id=getattr(request.state, "request_id", ""))


@router.post("/nonce")
def nonce_(body: NonceIn, db: DB):
    """A single-use nonce (5 minutes) for one organization: sign it into the GetCallerIdentity
    request as the X-Strata-IAM-Nonce header."""
    return nonce(body, db)


@router.post("/login")
def login_(body: LoginIn, request: Request, db: DB):
    """Exchange a signed sts:GetCallerIdentity request for a token of at most an hour."""
    return login(body, request, db)


@router.get("/actions")
def actions():
    """The strata: action catalog: actions, resource ARNs, condition keys."""
    return catalog.as_json()
