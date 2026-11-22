import uvicorn

from . import create_app
from .config import Settings

if __name__ == "__main__":
    settings = Settings.from_env()
    if not settings.admin_token:
        raise SystemExit("CP_ADMIN_TOKEN must be set")
    uvicorn.run(create_app(settings), host="0.0.0.0", port=8080)
