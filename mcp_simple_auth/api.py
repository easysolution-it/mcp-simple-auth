"""Public interface for building an authenticated MCP application."""

from mcp.server import MCPServer

from .admin_web import AdminWebConfig, create_admin_app
from .admin import AccountAdmin, AuthProviderAdmin, AuthorizationProviderAdmin, OperatorAdmin, account_admin
from .authorization import (Authorization, AuthorizationContext, AuthorizationProvider,
                            AuthorizationRequest, Decision, SingleAuthorizationProvider,
                            current_authorization, RequestContext, get_request_context)
from .rbac import EffectivePermissions, RBACAdmin, Rule, SQLiteAuthorizationProvider, rbac_admin
from .modules import DemoModule, DiagnosticsModule, MCPModule
from .passwords import hash_password, verify_password
from .providers import AuthProvider, Identity, IdentityDisabled, ProviderUnavailable, SingleProvider
from .simple_auth_provider import SimpleAuthSettings as EnvironmentSettings
from .unified import create_app

__all__ = [
    "current_subject",
    "Authorization",
    "AuthorizationContext",
    "AuthorizationProvider",
    "AuthorizationRequest",
    "Decision",
    "SingleAuthorizationProvider",
    "SQLiteAuthorizationProvider",
    "EffectivePermissions",
    "Rule",
    "RBACAdmin",
    "rbac_admin",
    "current_authorization",
    "RequestContext",
    "get_request_context",
    "account_admin",
    "AccountAdmin",
    "OperatorAdmin",
    "AuthProviderAdmin",
    "AuthorizationProviderAdmin",
    "AuthProvider",
    "Identity",
    "IdentityDisabled",
    "ProviderUnavailable",
    "SingleProvider",
    "verify_password",
    "AuthConfig",
    "EnvironmentSettings",
    "MCPServer",
    "MCPModule",
    "DemoModule",
    "DiagnosticsModule",
    "create_app",
    "create_admin_app",
    "AdminWebConfig",
    "hash_password",
]


class AuthConfig(EnvironmentSettings):
    """Use only Python arguments and field defaults, ignoring environment and dotenv."""

    model_config = dict(populate_by_name=True, extra="forbid", env_file=None)

    @classmethod
    def settings_customise_sources(cls, settings_cls, **sources):
        return (sources["init_settings"],)


def current_subject(ctx) -> str:
    """Get the verified request subject for application authorization checks."""
    from mcp.server.auth.middleware.bearer_auth import AuthenticatedUser

    request = ctx.request_context.request
    user = request.scope.get("user") if request is not None else None
    if not isinstance(user, AuthenticatedUser) or not user.access_token.subject:
        raise ValueError("Authentication required")
    return user.access_token.subject
