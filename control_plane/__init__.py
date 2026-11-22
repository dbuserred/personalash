"""Regional multi-tenant control plane (reference implementation of PRD V8)."""


def create_app(*args, **kwargs):
    from .app import create_app as _create_app

    return _create_app(*args, **kwargs)


__all__ = ["create_app"]
