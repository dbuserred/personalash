"""The password hash is slow on purpose (scrypt, N=2^17; tokens.hash_password) and waits for a
per-process slot. On the event loop it would stall every request on that worker, so no `async def`
may reach it except through run_in_threadpool. A static check: it follows calls by name through
the control plane's own functions, and an argument handed to run_in_threadpool doesn't count."""
import ast
import pathlib

ROOT = pathlib.Path(__file__).resolve().parents[1] / "control_plane"
SINKS = {"hash_password", "check_password"}
OFFLOAD = {"run_in_threadpool", "run_sync", "to_thread"}


def _functions():
    out = {}
    for p in ROOT.rglob("*.py"):
        for n in ast.walk(ast.parse(p.read_text())):
            if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)):
                out.setdefault(n.name, []).append((p, n))
    return out


FUNCS = _functions()
# Names defined at most twice: common names (get, run, ...) would join unrelated code.
FOLLOW = {k for k, v in FUNCS.items() if len(v) <= 2} | SINKS


def _name(f):
    return f.id if isinstance(f, ast.Name) else f.attr if isinstance(f, ast.Attribute) else None


def _walk(fn):
    """The nodes of fn's own body: a nested function is code of its own, reached by name."""
    todo = list(ast.iter_child_nodes(fn))
    while todo:
        n = todo.pop()
        yield n
        if not isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)):
            todo.extend(ast.iter_child_nodes(n))


def _calls(fn):
    """What fn runs on its own thread: the names it calls, or hands to a call as a function, except
    what it hands to run_in_threadpool; a nested function so used is followed into."""
    nested = {n.name: n for n in _walk(fn) if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))}
    out, skip, lambdas = set(), set(), []
    for c in _walk(fn):
        if isinstance(c, ast.Call) and _name(c.func) in OFFLOAD:
            skip.update(id(x) for a in c.args for x in ast.walk(a))
    for c in _walk(fn):
        if isinstance(c, ast.Lambda) and id(c) not in skip:
            lambdas.append(c)
        if isinstance(c, ast.Call) and id(c) not in skip:
            names = [_name(c.func)] + [a.id for a in c.args if isinstance(a, ast.Name) and id(a) not in skip]
            for n in names:
                if n in nested:
                    out |= _calls(nested.pop(n))
                elif n in FOLLOW:
                    out.add(n)
    for lam in lambdas:
        out |= _calls(lam)
    return out


def _path_to_sink(name, seen):
    if name in SINKS:
        return [name]
    if name in seen:
        return None
    seen.add(name)
    for _, fn in FUNCS.get(name, ()):
        if isinstance(fn, ast.AsyncFunctionDef):
            continue
        for c in _calls(fn):
            if (r := _path_to_sink(c, seen)) is not None:
                return [name, *r]
    return None


def test_no_async_route_hashes_a_password_on_the_event_loop():
    bad = []
    for name, defs in FUNCS.items():
        for p, fn in defs:
            if isinstance(fn, ast.AsyncFunctionDef):
                for c in _calls(fn):
                    if (r := _path_to_sink(c, set())) is not None:
                        bad.append(f"{p.relative_to(ROOT.parent)}:{fn.lineno} {name} -> {' -> '.join(r)}")
                        break
    assert not bad, "hash off the event loop (run_in_threadpool):\n" + "\n".join(bad)
