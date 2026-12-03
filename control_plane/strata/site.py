"""The Strata website and dashboard: static pages that are clients of /strata/v1, /v1 and /p."""
from __future__ import annotations

from pathlib import Path

from fastapi import APIRouter
from fastapi.responses import HTMLResponse, Response

router = APIRouter(include_in_schema=False)
STATIC = Path(__file__).parent / "static"
# Scripts only from files Strata serves: the pages have no inline script or event-handler attribute,
# so markup that slipped into a page can't run (TM-CONSOLE-1). Inline
# styles stay allowed (style attributes are not code).
HEADERS = {"Content-Security-Policy": "default-src 'self'; script-src 'self'; "
                                      "style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; "
                                      "connect-src 'self'; frame-ancestors 'none'; base-uri 'none'",
           "X-Frame-Options": "DENY", "Cache-Control": "no-cache"}


def _page(name: str) -> HTMLResponse:
    return HTMLResponse((STATIC / name).read_text(), headers=HEADERS)


@router.get("/")
def landing():
    return _page("index.html")


@router.get("/dashboard")
@router.get("/dashboard/{rest:path}")
def dashboard(rest: str = ""):
    return _page("app.html")


@router.get("/strata-static/{name}")
def asset(name: str):
    path = STATIC / name
    if "/" in name or name.startswith(".") or not path.is_file() or path.suffix not in (".js", ".css", ".svg"):
        return Response(status_code=404)
    kind = {".js": "text/javascript", ".css": "text/css", ".svg": "image/svg+xml"}[path.suffix]
    return Response(path.read_bytes(), media_type=kind, headers={"Cache-Control": "no-cache"})
