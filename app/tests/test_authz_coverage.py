"""Complete mediation, checked automatically (Part 1, Q3.4): every document route must go through
authorize(), and every admin route through require_admin. A new route that forgets it fails here."""
from fastapi.routing import APIRoute

from server.authz import require_admin
from server.main import app


def _dependencies(dependant):
    for d in dependant.dependencies:
        yield d.call
        yield from _dependencies(d)


def test_every_document_route_is_authorized():
    checked = 0
    for route in app.routes:
        if isinstance(route, APIRoute) and "{doc_id}" in route.path:
            actions = [getattr(c, "authz_action", None) for c in _dependencies(route.dependant)]
            assert any(actions), f"{route.methods} {route.path} does not call doc_access()"
            checked += 1
    assert checked >= 9


def test_every_admin_route_requires_admin():
    checked = 0
    for route in app.routes:
        if isinstance(route, APIRoute) and route.path.startswith("/api/admin"):
            assert require_admin in list(_dependencies(route.dependant)), route.path
            checked += 1
    assert checked >= 9
