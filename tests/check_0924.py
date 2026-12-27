"""Focused Web Admin checks with disposable identities and SQLite."""
from tempfile import TemporaryDirectory

from starlette.testclient import TestClient

from check_console_ui import ORIGIN, PASSWORD, post, settings, t01 as check_navigation
from mcp_simple_auth.api import (AdminWebConfig, AuthorizationRequest, DemoModule, Identity, Rule,
                                 SQLiteAuthorizationProvider, create_app, rbac_admin)


class Directory:
    name = "directory"
    admin_capabilities = frozenset({"search_users", "groups", "get_user"})
    user = Identity(name, "Alex", "42", ("staff",))

    def resolve(self, subject):
        return self.user if subject == self.user.subject else None

    def authenticate(self, username, password):
        return None

    def admin_execute(self, operation, **params):
        if operation == "groups":
            return ["staff"]
        if operation == "get_user":
            return self.resolve(params["subject"])
        return [self.user]


def forms(c):
    page = post(c, c.get("/admin"), "login", username="tester", password=PASSWORD, provider="single")
    assert page.status_code == 200 and 'aria-current="page"' in page.text
    page = c.get("/admin?section=Users&source=directory")
    assert 'value="directory:42"' in page.text and 'value="tester"' not in page.text
    page = c.get("/admin?section=Groups&source=directory")
    assert 'select name="external"' in page.text and 'value="staff"' in page.text
    mapping = dict(provider="directory", external="staff", group="operations")
    page = post(c, page, "map_group", confirm="yes", **mapping)
    assert 'value="operations"' in page.text and "Remove Group Mapping" in page.text
    page = post(c, page, "unmap_group", **mapping)
    assert page.status_code == 403
    page = post(c, page, "assign", group="operations", role="reader", confirm="yes")
    page = post(c, page, "assignments", group="operations")
    assert 'name="role" value="reader"' in page.text and "Remove Role Assignment" in page.text
    page = post(c, page, "effective", subject="directory:42")
    assert 'value="directory:42" selected' in page.text
    return page


def permissions(c, cfg, page):
    engine = SQLiteAuthorizationProvider(cfg.db_path)
    user = Directory.user
    def view():
        nonlocal page
        response = post(c, page, "effective", subject=user.subject)
        assert response.status_code == 200
        page = response
        return response.text

    with rbac_admin(cfg) as admin:
        admin.add_rule(Rule(permission="mcp.access"), subject=user.subject)
        admin.add_rule(Rule(permission="demo.time.*"), role="reader")
    text = view()
    assert "Missing module permission · demo.access" in text and "Inherited via role · reader" in text
    assert "Direct · directory:42" in text and "demo.time.*" in text
    request = AuthorizationRequest(user, "demo.time.read", "demo", "get_time")
    assert engine.check(request).allowed
    with rbac_admin(cfg) as admin:
        admin.add_rule(Rule(permission="demo.access"), group="operations")
    text = view()
    assert "Inherited via group · operations" in text and "Accessible" in text
    with rbac_admin(cfg) as admin:
        key = admin.add_rule(Rule(permission=request.permission, effect="deny"), subject=user.subject)
    assert not engine.check(request).allowed and "Denied feature permission" in view()
    with rbac_admin(cfg) as admin:
        admin.remove_rule(key)
        admin.add_rule(Rule(permission=request.permission, effect="deny", context={"zone": "west"}),
                       subject=user.subject)
    assert not engine.check(request).allowed
    assert engine.check(AuthorizationRequest(user, request.permission, "demo", "get_time",
                                             context={"zone": "east"})).allowed
    assert 'class="badge Conditional"' in view()
    print("T02 PASS")


if __name__ == "__main__":
    with TemporaryDirectory() as directory:
        check_navigation(directory)
        cfg = settings(directory + "/integrated.db", ["admin.*"]).model_copy(
            update={"providers": "single,directory"})
        app = create_app(cfg, ORIGIN, modules=[DemoModule()], auth_providers=(Directory(),),
                         admin_web=AdminWebConfig())
        with TestClient(app, base_url=ORIGIN) as client:
            current = forms(client)
            print("T01 integrated forms PASS")
            permissions(client, cfg, current)
