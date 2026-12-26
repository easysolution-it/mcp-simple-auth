"""SQLite authorization. No authentication or OAuth state is managed here."""
from collections.abc import Iterator
from contextlib import closing, contextmanager
import json
from pathlib import Path
import sqlite3
from typing import Literal, TYPE_CHECKING

from pydantic import BaseModel, ConfigDict, Field

from .audit import AuditLog
from .authorization import AuthorizationRequest, Decision, PERMISSION
from .providers import Identity

if TYPE_CHECKING:
    from .simple_auth_provider import SimpleAuthSettings


class Rule(BaseModel):
    """Equality selectors. No expressions or application query syntax."""
    model_config = ConfigDict(extra="forbid", frozen=True, strict=True)
    permission: str = Field(pattern=r"^(\*|[a-z][a-z0-9_-]*(\.[a-z][a-z0-9_-]*)*(\.\*|\.[a-z][a-z0-9_-]*))$")
    effect: Literal["allow", "deny"] = "allow"
    module: str | None = Field(default=None, min_length=1)
    feature: str | None = Field(default=None, min_length=1)
    resource_type: str | None = Field(default=None, min_length=1)
    resource_id: str | None = Field(default=None, min_length=1)
    context: dict[str, str] = Field(default_factory=dict)
    visibility_only: bool = False

    def covers(self, permission: str) -> bool:
        return (self.permission == "*" or self.permission == permission or
                (self.permission.endswith(".*") and permission.startswith(self.permission[:-1])))

    def matches(self, request: AuthorizationRequest) -> bool:
        if not self.covers(request.permission) or (self.visibility_only and not request.discovery):
            return False
        if self.resource_type and not request.resource_id and self.effect == "allow":
            return False
        for field in ("module", "feature", "resource_type", "resource_id"):
            required = getattr(self, field)
            actual = getattr(request, field)
            if required is not None and actual != required:
                if actual is not None or self.effect != "deny":
                    return False
        for key, value in self.context.items():
            actual = (request.context or {}).get(key)
            if actual != value and (actual is not None or self.effect != "deny"):
                return False
        return True

    @property
    def conditional(self) -> bool:
        return bool(self.module or self.feature or self.resource_type or self.resource_id
                    or self.context or self.visibility_only)


class EffectivePermissions(BaseModel):
    assigned_roles: list[str]
    effective_roles: list[str]
    effective_permissions: list[str]
    denials: list[str]
    conditional_rules: list[Rule]
    wildcard_grants: list[str]


_SCHEMA = (
    "CREATE TABLE IF NOT EXISTS rbac_roles (name TEXT PRIMARY KEY NOT NULL)",
    """CREATE TABLE IF NOT EXISTS rbac_assignments (
        principal TEXT NOT NULL, role TEXT NOT NULL REFERENCES rbac_roles(name)
        ON UPDATE CASCADE ON DELETE CASCADE, PRIMARY KEY(principal,role))""",
    """CREATE TABLE IF NOT EXISTS rbac_groups (
        provider TEXT NOT NULL, external_name TEXT NOT NULL, local_name TEXT NOT NULL,
        PRIMARY KEY(provider,external_name,local_name))""",
    """CREATE TABLE IF NOT EXISTS rbac_rules (
        id INTEGER PRIMARY KEY AUTOINCREMENT, principal TEXT,
        role TEXT REFERENCES rbac_roles(name) ON UPDATE CASCADE ON DELETE CASCADE,
        rule TEXT NOT NULL CHECK(json_valid(rule)), CHECK((principal IS NULL) != (role IS NULL)))""",
    "CREATE UNIQUE INDEX IF NOT EXISTS rbac_direct ON rbac_rules(principal,rule)",
    "CREATE UNIQUE INDEX IF NOT EXISTS rbac_inherited ON rbac_rules(role,rule)",
)


def _connect(path: str) -> sqlite3.Connection:
    if not path or path == ":memory:":
        raise ValueError("SQLite authorization requires a shared database file")
    db = sqlite3.connect(path)
    db.execute("PRAGMA foreign_keys=ON")
    return db


def _initialize(db: sqlite3.Connection) -> None:
    db.execute("BEGIN IMMEDIATE")
    for statement in _SCHEMA:
        db.execute(statement)


def _snapshot(db: sqlite3.Connection, identity: Identity) -> tuple[list[str], list[str], list[Rule]]:
    user = "user:" + identity.subject
    groups = db.execute("""SELECT DISTINCT local_name FROM rbac_groups
        WHERE provider=? AND external_name IN (SELECT value FROM json_each(?))""",
                        (identity.provider, json.dumps(sorted(identity.groups))))
    principals = json.dumps([user, *("group:" + row[0] for row in groups)])
    assignments = db.execute("""SELECT principal,role FROM rbac_assignments
        WHERE principal IN (SELECT value FROM json_each(?))""", (principals,)).fetchall()
    direct = sorted(r for p, r in assignments if p == user)
    roles = sorted({r for _, r in assignments})
    rows = db.execute("""SELECT DISTINCT rule FROM rbac_rules
        WHERE principal IN (SELECT value FROM json_each(?))
           OR role IN (SELECT value FROM json_each(?)) ORDER BY rule""",
                      (principals, json.dumps(roles)))
    return direct, roles, [Rule.model_validate_json(row[0]) for row in rows]


def _effective(db: sqlite3.Connection, identity: Identity) -> EffectivePermissions:
    direct, roles, rules = _snapshot(db, identity)
    denies = [r for r in rules if r.effect == "deny"]
    grants = [r.permission for r in rules if r.effect == "allow" and not r.conditional]
    return EffectivePermissions(
        assigned_roles=direct, effective_roles=roles,
        effective_permissions=[p for p in grants if "*" not in p and not any(d.covers(p) for d in denies)],
        denials=[r.permission for r in denies if not r.conditional],
        wildcard_grants=[p for p in grants if "*" in p],
        conditional_rules=[r for r in rules if r.conditional],
    )


class SQLiteAuthorizationProvider:
    name = "sqlite"

    def __init__(self, path: str):
        self.path = str(Path(path).absolute()) if path and path != ":memory:" else path
        Path(self.path).parent.mkdir(parents=True, exist_ok=True)
        with closing(_connect(self.path)) as db, db:
            _initialize(db)

    def check(self, request: AuthorizationRequest) -> Decision:
        if not PERMISSION.fullmatch(request.permission):
            return Decision(False, "missing_permission")
        with closing(_connect(self.path)) as db, db:
            db.execute("BEGIN")
            _, _, rules = _snapshot(db, request.identity)
        grants = []
        for rule in rules:
            if rule.matches(request):
                if rule.effect == "deny":
                    return Decision(False, "denied")
                grants.append(rule)
        if not grants:
            return Decision(False, "denied")
        # Concrete selectors were checked above. Return the matching application
        # context alternatives unless an unrestricted alternative also applies.
        constraints = None
        if all(r.context for r in grants):
            constraints = {"any_of": [r.context for r in grants]}
        return Decision(True, constraints=constraints)

    def effective(self, identity: Identity) -> EffectivePermissions:
        with closing(_connect(self.path)) as db, db:
            db.execute("BEGIN")
            return _effective(db, identity)


def _name(value: str) -> str:
    if not isinstance(value, str) or not value.strip() or "\x00" in value:
        raise ValueError("Expected a non-empty identifier")
    return value


class RBACAdmin:
    """Trusted, synchronous unit of work. Use rbac_admin to open a transaction."""

    admin_capabilities = frozenset({
        "roles", "assignments", "mappings", "create_role", "rename_role", "delete_role",
        "assign", "unassign", "map_group", "unmap_group", "rules", "add_rule", "remove_rule", "effective",
    })

    def admin_execute(self, operation, **params):
        if operation not in self.admin_capabilities:
            raise NotImplementedError(operation)
        return getattr(self, operation)(**params)

    def __init__(self, db: sqlite3.Connection, audit: AuditLog, actor: Identity | None):
        self._actor = actor
        self._db = db
        self._audit = audit

    def _change(self, operation: str, sql: str, *args: object) -> sqlite3.Cursor:
        cursor = self._db.execute(sql, args)
        if not cursor.rowcount:
            raise KeyError("Unknown RBAC entry")
        if operation.startswith("add_"):
            target = str(cursor.lastrowid)
        elif operation == "rename_role":
            target = str(args[1])
        elif operation in {"assign", "unassign", "map_group", "unmap_group"}:
            target = json.dumps(args)
        else:
            target = str(args[0])
        self._audit.record("authorization_changed", self._actor, authorization_provider="sqlite",
                           module="rbac", feature=operation, target=target)
        return cursor

    def roles(self) -> list[str]:
        return [r[0] for r in self._db.execute("SELECT name FROM rbac_roles ORDER BY name")]

    def assignments(self, *, subject: str | None = None, group: str | None = None) -> list[str]:
        return [r[0] for r in self._db.execute(
            "SELECT role FROM rbac_assignments WHERE principal=? ORDER BY role",
            (self._principal(subject, group),))]

    def mappings(self, provider: str) -> list[tuple[str, str]]:
        return self._db.execute("SELECT external_name,local_name FROM rbac_groups "
                                "WHERE provider=? ORDER BY external_name,local_name", (provider,)).fetchall()

    def create_role(self, name: str) -> None:
        self._change("create_role", "INSERT INTO rbac_roles VALUES (?)", _name(name))

    def rename_role(self, name: str, new_name: str) -> None:
        self._change("rename_role", "UPDATE rbac_roles SET name=? WHERE name=?", _name(new_name), name)

    def delete_role(self, name: str) -> None:
        self._change("delete_role", "DELETE FROM rbac_roles WHERE name=?", name)

    @staticmethod
    def _principal(subject: str | None, group: str | None) -> str:
        if subject is not None and group is None:
            return "user:" + _name(subject)
        if group is not None and subject is None:
            return "group:" + _name(group)
        raise ValueError("Specify exactly one subject or group")

    def assign(self, role: str, *, subject: str | None = None, group: str | None = None) -> None:
        self._change("assign", "INSERT INTO rbac_assignments VALUES (?,?)", self._principal(subject, group), role)

    def unassign(self, role: str, *, subject: str | None = None, group: str | None = None) -> None:
        self._change("unassign", "DELETE FROM rbac_assignments WHERE principal=? AND role=?",
                     self._principal(subject, group), role)

    def map_group(self, provider: str, external: str, group: str) -> None:
        self._change("map_group", "INSERT INTO rbac_groups VALUES (?,?,?)",
                     _name(provider), _name(external), _name(group))

    def unmap_group(self, provider: str, external: str, group: str) -> None:
        self._change("unmap_group", """DELETE FROM rbac_groups
            WHERE provider=? AND external_name=? AND local_name=?""", provider, external, group)

    def add_rule(self, rule: Rule, *, role: str | None = None, subject: str | None = None,
                 group: str | None = None) -> int:
        principal = None if role is not None else self._principal(subject, group)
        if role is not None and (subject is not None or group is not None):
            raise ValueError("Specify exactly one target")
        data = json.dumps(rule.model_dump(), sort_keys=True)
        Rule.model_validate_json(data)
        cursor = self._change("add_" + rule.effect,
                              "INSERT INTO rbac_rules(principal,role,rule) VALUES (?,?,?)",
                              principal, role, data)
        return int(cursor.lastrowid)

    def remove_rule(self, rule_id: int) -> None:
        self._change("remove_rule", "DELETE FROM rbac_rules WHERE id=?", rule_id)

    def rules(self, *, role: str | None = None, subject: str | None = None,
              group: str | None = None) -> dict[int, Rule]:
        if role is not None and (subject is not None or group is not None):
            raise ValueError("Specify exactly one target")
        principal = self._principal(subject, group) if role is None else None
        return {key: Rule.model_validate_json(data) for key, data in self._db.execute(
            "SELECT id,rule FROM rbac_rules WHERE principal=? OR role=?", (principal, role))}

    def effective(self, identity: Identity) -> EffectivePermissions:
        return _effective(self._db, identity)


@contextmanager
def rbac_admin(settings: "SimpleAuthSettings", *, actor: Identity | None = None) -> Iterator[RBACAdmin]:
    """Commit rules and their audit records together, or abort on exception."""
    if settings.authorization_provider != "sqlite":
        raise ValueError("Select SQLite authorization before administering it")
    Path(settings.db_path).parent.mkdir(parents=True, exist_ok=True)
    with closing(_connect(settings.db_path)) as db, db:
        audit = AuditLog(db, None, settings.audit_enabled, settings.audit_retention_days)
        _initialize(db)
        yield RBACAdmin(db, audit, actor)
