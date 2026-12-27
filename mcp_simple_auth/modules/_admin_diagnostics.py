"""Read-only projections for the optional diagnostics module."""
from datetime import datetime, timezone
from functools import partial
import inspect
import time
from typing import Annotated, Any

import anyio
from mcp.server.mcpserver import Context
from pydantic import Field

from ..admin import _PERMISSIONS, _USERS, _capabilities
from ..authorization import get_request_context
from ..providers import Identity
from ..rbac import RBACAdmin, Rule, SQLiteAuthorizationProvider
from ..simple_auth_provider import ACCESS_TTL, REFRESH_TTL

PERMISSIONS = {
    "get_rbac_configuration": "admin.diagnostics.rbac",
    "get_user_permissions": "admin.diagnostics.users",
    "get_mcp_permissions": "admin.diagnostics.mcp",
    "get_auth_configuration": "admin.diagnostics.auth",
    "get_oauth_sessions": "admin.diagnostics.oauth",
}
Limit = Annotated[int, Field(strict=True, ge=1, le=100)]
Offset = Annotated[int, Field(strict=True, ge=0, le=1000000)]


def _rule(rule):
    # Application context can contain private values. Expose selectors only.
    return dict(rule.model_dump(exclude={"context", "resource_id"}, exclude_none=True),
                context_keys=sorted(rule.context), resource_id_required=rule.resource_id is not None,
                conditional=rule.conditional)


async def _enumerate(backend, operation, limit, timeout, **params):
    if operation not in _capabilities(backend, _USERS):
        return None
    try:
        call = partial(backend.admin_execute, operation, limit=limit, **params)
        with anyio.fail_after(timeout):
            result = call() if inspect.iscoroutinefunction(backend.admin_execute) else await anyio.to_thread.run_sync(
                call, abandon_on_cancel=True)
            if inspect.isawaitable(result):
                result = await result
        entries = result[:limit]
        if operation == "groups":
            return list(entries) if all(type(g) is str for g in entries) else None
        if all(type(u) is Identity and u.provider == backend.name for u in entries):
            return [dict(provider=u.provider, subject=u.subject, username=u.username) for u in entries]
    except Exception:
        return None
    return None


def _configuration(service, guard, security, web):
    s = service.settings
    return dict(authentication=list(service.providers.active), authorization=guard.auth.name,
                authentication_timeout=s.provider_timeout, authorization_timeout=guard.auth.timeout,
                access_seconds=ACCESS_TTL, refresh_seconds=REFRESH_TTL,
                login_attempts=s.login_max_attempts, account_attempts=s.login_account_max_attempts,
                login_window_seconds=s.login_window_seconds, totp_attempts=s.totp_max_attempts,
                totp_window_seconds=s.totp_window_seconds, totp_configured=bool(s.totp_encryption_key),
                audit=s.audit_enabled, audit_ip=s.audit_log_ip, retention_days=s.audit_retention_days,
                single_admin_audit=s.single_admin_audit, trusted_proxies=list(s.trusted_proxies),
                allowed_hosts=list(security.allowed_hosts), allowed_origins=list(security.allowed_origins),
                dev_mode=s.dev_mode, web_admin=web is not None,
                admin_session_seconds=web.session_seconds if web else None)


def _sessions(db, subject, client_id, limit, offset):
    clients = db.execute("""
        SELECT key FROM oauth_state WHERE namespace='clients' AND (? IS NULL OR key=?)
        AND (? IS NULL OR key IN (SELECT json_extract(value,'$.client_id') FROM oauth_state
            WHERE namespace IN ('tokens','refresh_tokens') AND json_extract(value,'$.subject')=?))
        ORDER BY key LIMIT ? OFFSET ?
    """, (client_id, client_id, subject, subject, limit, offset))
    rows = db.execute("""
        SELECT namespace, json_extract(value,'$.client_id') AS client,
               json_extract(value,'$.subject') AS owner, json_extract(value,'$.expires_at') AS expiry
        FROM oauth_state WHERE namespace IN ('tokens','refresh_tokens')
          AND (? IS NULL OR client=?) AND (? IS NULL OR owner=?)
        ORDER BY owner,client,namespace,expiry,rowid LIMIT ? OFFSET ?
    """, (client_id, client_id, subject, subject, limit, offset))
    now = time.time()
    grants = []
    for kind, client, owner, expiry in rows:
        known = type(expiry) in (float, int) and 0 <= expiry < 253402300800
        grants.append(dict(kind="access" if kind == "tokens" else "refresh",
                           client_id=client, subject=owner,
                           status=("expired" if expiry <= now else "unexpired") if known else "unknown",
                           expires_at=datetime.fromtimestamp(expiry, timezone.utc).isoformat() if known else None))
    return dict(clients=[c for c, in clients], grants=grants)


def register(server, annotations, authenticated, service, active, guard, security, web):
    db = service.db
    manager = service.providers
    sqlite = isinstance(guard.auth.provider, SQLiteAuthorizationProvider)

    async def authorize(ctx, name, *operations):
        authenticated(ctx)
        request = get_request_context()
        await request.require_permission(PERMISSIONS[name], module="diagnostics", feature=name)
        for operation in operations:
            await request.require_permission(_PERMISSIONS[operation], module="admin", feature=operation)

    @server.tool(annotations=annotations)
    async def get_rbac_configuration(ctx: Context, provider: str | None = None, query: str = "",
                                     limit: Limit = 20, offset: Offset = 0) -> dict[str, Any]:
        """List provider directory samples and local RBAC tables. Offset applies to local tables only."""
        await authorize(ctx, "get_rbac_configuration", "search_users", "groups", "roles",
                        "mappings", "assignments", "rules")
        directories = {}
        for name, backend in manager.active.items():
            if provider is None or provider == name:
                directories[name] = dict(
                    users=await _enumerate(backend, "search_users", limit, manager.timeout, query=query),
                    external_groups=await _enumerate(backend, "groups", limit, manager.timeout))
        if not sqlite:
            return dict(directories=directories, local_rbac=None)

        def page(sql, *args):
            return db.execute(sql + " LIMIT ? OFFSET ?", (*args, limit, offset))

        mappings = page("""SELECT provider,external_name,local_name FROM rbac_groups
                           WHERE ? IS NULL OR provider=? ORDER BY 1,2,3""", provider, provider)
        groups = page("""SELECT local_name FROM rbac_groups UNION
                         SELECT substr(principal,7) FROM rbac_assignments WHERE principal LIKE 'group:%' UNION
                         SELECT substr(principal,7) FROM rbac_rules WHERE principal LIKE 'group:%' ORDER BY 1""")
        known = page("""SELECT substr(principal,6) FROM rbac_assignments WHERE principal LIKE 'user:%'
                        UNION SELECT substr(principal,6) FROM rbac_rules WHERE principal LIKE 'user:%'
                        ORDER BY 1""")
        assignments = page("SELECT principal,role FROM rbac_assignments ORDER BY 1,2")
        rules = page("SELECT id,principal,role,rule FROM rbac_rules ORDER BY id")
        return dict(directories=directories, local_rbac=dict(
            referenced_subjects=[u for u, in known],
            groups=[g for g, in groups], roles=[r for r, in page("SELECT name FROM rbac_roles ORDER BY name")],
            mappings=[dict(provider=p, external=e, local=g) for p, e, g in mappings],
            assignments=[dict(principal=p, role=r) for p, r in assignments],
            rules=[dict(id=i, principal=p, role=r, **_rule(Rule.model_validate_json(data)))
                   for i, p, r, data in rules]))

    @server.tool(annotations=annotations)
    async def get_user_permissions(ctx: Context, provider: str, subject: str, limit: Limit = 50,
                                   offset: Offset = 0) -> dict[str, Any]:
        """Inspect one canonical subject. Conditional rules require the matching request context."""
        await authorize(ctx, "get_user_permissions", "effective", "rules", "assignments", "mappings")
        owner = subject.partition(":")[0] if ":" in subject else "single"
        target = await manager.resolve(subject) if owner == provider else None
        if target is None or target.provider != provider or target.subject != subject:
            return {"available": False}
        if not sqlite:
            return dict(available=False, provider=provider, subject=subject, reason="SQLite snapshot unavailable")
        admin = RBACAdmin(db, service.audit, None)
        effective = admin.effective(target)
        direct = admin.rules(subject=subject)
        inherited = {role for external, group in admin.mappings(provider) if external in target.groups
                     for role in admin.assignments(group=group)}
        data = effective.model_dump(exclude={"conditional_rules"})
        data.update(inherited_roles=sorted(inherited), direct_rules=[_rule(r) for _, r in sorted(direct.items())],
                    conditional_rules=[_rule(r) for r in effective.conditional_rules])
        return dict(available=True, provider=provider, subject=subject,
                    totals={k: len(v) for k, v in data.items()},
                    **{k: v[offset:offset+limit] for k, v in data.items()})

    @server.tool(annotations=annotations)
    async def get_mcp_permissions(ctx: Context, module: str | None = None, limit: Limit = 50,
                                  offset: Offset = 0) -> dict[str, Any]:
        """List registered feature requirements, independently of any user's grants."""
        await authorize(ctx, "get_mcp_permissions")
        features = [dict(kind=kind, name=f.name, module=f.module, module_permission=f.module + ".access",
                         permission=f.permission)
                    for (kind, _), f in guard.features.items() if module is None or module == f.module]
        modules = sorted(set(active).union(f.module for f in guard.features.values()))
        return dict(server_permission="mcp.access", modules=[m for m in modules if module in (None, m)][:limit],
                    total=len(features), features=features[offset:offset+limit])

    @server.tool(annotations=annotations)
    async def get_auth_configuration(ctx: Context) -> dict[str, Any]:
        """Read selected service settings without credential or session material."""
        await authorize(ctx, "get_auth_configuration")
        return _configuration(service, guard, security, web)

    @server.tool(annotations=annotations)
    async def get_oauth_sessions(ctx: Context, subject: str | None = None, client_id: str | None = None,
                                 limit: Limit = 20, offset: Offset = 0) -> dict[str, Any]:
        """Read client IDs and UTC grant expirations. Unexpired does not guarantee access."""
        await authorize(ctx, "get_oauth_sessions", "grants")
        return _sessions(db, subject, client_id, limit, offset)
