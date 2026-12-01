"""Unit tests for the RBAC module.

Run from the directory that contains ``rbac_siem/``::

    python -m pytest rbac_siem/rbac/tests -v

The HTTP tests need ``fastapi`` and ``httpx`` and are skipped if either is
missing. The core tests need only pytest.
"""

import dataclasses
import logging
from types import MappingProxyType

import pytest

from rbac_siem.rbac import (
    AuthenticatedUser,
    AuthenticationRequiredError,
    AuthorizationDeniedError,
    AuthorizationReason,
    InvalidIdentityError,
    InvalidPermissionError,
    InvalidRoleError,
    Permission,
    Role,
    authorize,
    authorize_role_assignment,
    enforce,
    enforce_role_assignment,
    get_role_permissions,
    has_permission,
    role_has_permission,
)
from rbac_siem.rbac import permissions as permissions_module

P = Permission

# The documented policy, written out independently of the implementation.
EXPECTED = {
    Role.ADMIN: {
        P.VIEW_DASHBOARD, P.VIEW_LOGS, P.VIEW_RBAC_STATUS, P.CHANGE_SENSITIVITY,
        P.MODIFY_FIREWALL_CONFIG, P.MANAGE_USERS, P.VIEW_SYSTEM_CONFIG,
    },
    Role.ANALYST: {
        P.VIEW_DASHBOARD, P.VIEW_LOGS, P.VIEW_RBAC_STATUS, P.VIEW_SYSTEM_CONFIG,
    },
    Role.VIEWER: {P.VIEW_DASHBOARD, P.VIEW_LOGS, P.VIEW_RBAC_STATUS},
}


def user(role: Role, user_id: str = "u-1") -> AuthenticatedUser:
    return AuthenticatedUser(user_id=user_id, role=role)


class _StrSubclass(str):
    pass


BAD_VALUES = [
    None, "", " ", "admin", "Admin", " ADMIN", "ADMIN ", "ADMIN\n", "ADMIN\x00",
    "ADMIN,VIEWER", "ADMIN|VIEWER", "*", "SUPERUSER", "ROOT", 0, 1, True, False,
    1.5, b"ADMIN", ["ADMIN"], ("ADMIN",), {"role": "ADMIN"}, object(),
    _StrSubclass("ADMIN"),
]


# ------------------------------- roles ---------------------------------


class TestRoles:
    def test_exact_role_set(self) -> None:
        assert {r.value for r in Role} == {"ADMIN", "ANALYST", "VIEWER"}

    @pytest.mark.parametrize("role", list(Role))
    def test_parse_accepts_member_and_exact_string(self, role: Role) -> None:
        assert Role.parse(role) is role
        assert Role.parse(role.value) is role

    @pytest.mark.parametrize("bad", BAD_VALUES)
    def test_parse_rejects_malformed_values(self, bad: object) -> None:
        with pytest.raises(InvalidRoleError):
            Role.parse(bad)

    def test_role_is_not_a_string(self) -> None:
        assert Role.ADMIN != "ADMIN"

    def test_error_message_does_not_echo_input(self) -> None:
        with pytest.raises(InvalidRoleError) as exc:
            Role.parse("ADMIN; DROP TABLE users")
        assert "DROP" not in str(exc.value)


# ----------------------------- permissions ------------------------------


class TestPermissions:
    @pytest.mark.parametrize("role", list(Role))
    def test_policy_matches_documented_table(self, role: Role) -> None:
        assert get_role_permissions(role) == EXPECTED[role]

    @pytest.mark.parametrize("role", list(Role))
    @pytest.mark.parametrize("perm", list(Permission))
    def test_every_role_permission_pair(self, role: Role, perm: Permission) -> None:
        assert role_has_permission(role, perm) is (perm in EXPECTED[role])

    def test_every_role_has_an_explicit_mapping(self) -> None:
        # Guards future role expansion: a new Role without a policy entry
        # fails here rather than silently relying on deny-by-default.
        assert set(permissions_module._ROLE_PERMISSIONS) == set(Role)

    def test_mapping_is_read_only(self) -> None:
        mapping = permissions_module._ROLE_PERMISSIONS
        assert isinstance(mapping, MappingProxyType)
        with pytest.raises(TypeError):
            mapping[Role.VIEWER] = frozenset(Permission)  # type: ignore[index]
        with pytest.raises(TypeError):
            del mapping[Role.VIEWER]  # type: ignore[attr-defined]

    def test_returned_permission_sets_are_immutable(self) -> None:
        perms = get_role_permissions(Role.VIEWER)
        assert isinstance(perms, frozenset)
        with pytest.raises(AttributeError):
            perms.add(Permission.MANAGE_USERS)  # type: ignore[attr-defined]
        assert Permission.MANAGE_USERS not in get_role_permissions(Role.VIEWER)

    def test_no_privilege_inheritance(self) -> None:
        assert get_role_permissions(Role.VIEWER) < get_role_permissions(Role.ANALYST)
        assert get_role_permissions(Role.ANALYST) < get_role_permissions(Role.ADMIN)
        # Only because the lists are explicit; prove the mapping does not
        # alias sets between roles.
        ids = {id(get_role_permissions(r)) for r in Role}
        assert len(ids) == len(Role)

    @pytest.mark.parametrize("bad", BAD_VALUES + ["VIEW_LOGS ", "view_logs", "*"])
    def test_permission_parse_rejects_malformed(self, bad: object) -> None:
        with pytest.raises(InvalidPermissionError):
            Permission.parse(bad)

    def test_role_has_permission_rejects_raw_values(self) -> None:
        with pytest.raises(InvalidRoleError):
            role_has_permission("ADMIN", Permission.VIEW_LOGS)  # type: ignore[arg-type]
        with pytest.raises(InvalidPermissionError):
            role_has_permission(Role.ADMIN, "VIEW_LOGS")  # type: ignore[arg-type]

    def test_unmapped_role_is_denied_everything(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(
            permissions_module, "_ROLE_PERMISSIONS", MappingProxyType({})
        )
        for perm in Permission:
            assert authorize(user(Role.ADMIN), perm).allowed is False


# ------------------------------ identity --------------------------------


class TestIdentity:
    @pytest.mark.parametrize("bad_role", ["ADMIN", "VIEWER", None, 1, {"r": 1}])
    def test_user_requires_role_enum(self, bad_role: object) -> None:
        with pytest.raises(InvalidRoleError):
            AuthenticatedUser(user_id="u-1", role=bad_role)  # type: ignore[arg-type]

    @pytest.mark.parametrize(
        "bad_id",
        [None, "", " ", " a", "a ", "a\nb", "a\x00", 1, b"x", "x" * 129,
         _StrSubclass("u-1")],
    )
    def test_user_rejects_bad_ids(self, bad_id: object) -> None:
        with pytest.raises(InvalidIdentityError):
            AuthenticatedUser(user_id=bad_id, role=Role.VIEWER)  # type: ignore[arg-type]

    def test_user_is_immutable(self) -> None:
        u = user(Role.VIEWER)
        with pytest.raises(dataclasses.FrozenInstanceError):
            u.role = Role.ADMIN  # type: ignore[misc]


# ----------------------------- authorization ----------------------------


class TestAuthorize:
    @pytest.mark.parametrize("role", list(Role))
    @pytest.mark.parametrize("perm", list(Permission))
    def test_decisions_follow_policy(self, role: Role, perm: Permission) -> None:
        result = authorize(user(role), perm)
        assert result.allowed is (perm in EXPECTED[role])
        assert bool(result) is result.allowed

    def test_admin_can_do_administrative_things(self) -> None:
        admin = user(Role.ADMIN)
        for perm in (P.MODIFY_FIREWALL_CONFIG, P.MANAGE_USERS, P.CHANGE_SENSITIVITY):
            assert has_permission(admin, perm)

    def test_analyst_views_logs_but_cannot_modify_firewall(self) -> None:
        analyst = user(Role.ANALYST)
        assert has_permission(analyst, P.VIEW_LOGS)
        assert not has_permission(analyst, P.MODIFY_FIREWALL_CONFIG)
        with pytest.raises(AuthorizationDeniedError):
            enforce(analyst, P.MODIFY_FIREWALL_CONFIG)

    def test_viewer_sees_dashboard_but_cannot_modify_settings(self) -> None:
        viewer = user(Role.VIEWER)
        assert has_permission(viewer, P.VIEW_DASHBOARD)
        for perm in (P.CHANGE_SENSITIVITY, P.MODIFY_FIREWALL_CONFIG, P.MANAGE_USERS,
                     P.VIEW_SYSTEM_CONFIG):
            assert not has_permission(viewer, perm)

    def test_result_is_falsy_when_denied(self) -> None:
        # Guards against the classic fail-open `if authorize(...)` bug.
        assert not authorize(user(Role.VIEWER), P.MANAGE_USERS)

    def test_missing_identity_rejected(self) -> None:
        result = authorize(None, P.VIEW_DASHBOARD)
        assert result.reason is AuthorizationReason.MISSING_IDENTITY
        with pytest.raises(AuthenticationRequiredError):
            enforce(None, P.VIEW_DASHBOARD)

    @pytest.mark.parametrize(
        "forged",
        ["ADMIN", {"user_id": "u", "role": "ADMIN"}, ("u", Role.ADMIN), Role.ADMIN, 1,
         object()],
    )
    def test_non_identity_objects_rejected(self, forged: object) -> None:
        assert authorize(forged, P.VIEW_DASHBOARD).reason is (
            AuthorizationReason.INVALID_IDENTITY
        )
        with pytest.raises(AuthenticationRequiredError):
            enforce(forged, P.VIEW_DASHBOARD)

    def test_look_alike_object_rejected(self) -> None:
        class Fake:
            user_id = "u-1"
            role = Role.ADMIN

        assert not has_permission(Fake(), P.MANAGE_USERS)

    def test_tampered_role_is_rejected(self) -> None:
        u = user(Role.VIEWER)
        object.__setattr__(u, "role", "ADMIN")  # simulate memory/serialization abuse
        assert not has_permission(u, P.MANAGE_USERS)
        assert not has_permission(u, P.VIEW_DASHBOARD)

    @pytest.mark.parametrize(
        "bad", [None, "", "*", "ALL", "view_logs", "VIEW_LOGS ", 1, ["VIEW_LOGS"]]
    )
    def test_unknown_permissions_rejected_even_for_admin(self, bad: object) -> None:
        result = authorize(user(Role.ADMIN), bad)
        assert result.allowed is False
        assert result.reason is AuthorizationReason.UNKNOWN_PERMISSION
        with pytest.raises(AuthorizationDeniedError):
            enforce(user(Role.ADMIN), bad)

    def test_string_permission_accepted_only_when_exact(self) -> None:
        assert has_permission(user(Role.VIEWER), "VIEW_LOGS")
        assert not has_permission(user(Role.VIEWER), "MANAGE_USERS")

    def test_errors_do_not_leak_internals(self) -> None:
        with pytest.raises(AuthorizationDeniedError) as exc:
            enforce(user(Role.VIEWER, "alice"), P.MANAGE_USERS)
        text = str(exc.value)
        assert text == "Access denied"
        for secret in ("MANAGE_USERS", "VIEWER", "alice"):
            assert secret not in text

    def test_denials_are_logged(self, caplog: pytest.LogCaptureFixture) -> None:
        with caplog.at_level(logging.WARNING, logger="rbac_siem.rbac.access_control"):
            authorize(user(Role.VIEWER, "alice"), P.MANAGE_USERS)
        assert "rbac_denied" in caplog.text
        assert "permission_not_granted" in caplog.text

    def test_attacker_value_not_logged_raw(
        self, caplog: pytest.LogCaptureFixture
    ) -> None:
        payload = "X\nrbac_denied forged-entry"
        with caplog.at_level(logging.WARNING, logger="rbac_siem.rbac.access_control"):
            authorize(user(Role.VIEWER), payload)
        assert "forged-entry" not in caplog.text


# --------------------------- role assignment -----------------------------


class TestRoleAssignment:
    def test_admin_can_assign_roles_to_others(self) -> None:
        admin = user(Role.ADMIN, "admin-1")
        assert enforce_role_assignment(admin, "u-2", Role.ANALYST) is Role.ANALYST
        assert enforce_role_assignment(admin, "u-2", "VIEWER") is Role.VIEWER

    @pytest.mark.parametrize("role", [Role.VIEWER, Role.ANALYST])
    def test_non_admin_cannot_assign_anything(self, role: Role) -> None:
        actor = user(role, "u-1")
        with pytest.raises(AuthorizationDeniedError):
            enforce_role_assignment(actor, "u-2", Role.ADMIN)

    @pytest.mark.parametrize("role", list(Role))
    def test_nobody_can_change_their_own_role(self, role: Role) -> None:
        actor = user(role, "u-1")
        result = authorize_role_assignment(actor, "u-1", Role.ADMIN)
        assert result.allowed is False
        with pytest.raises(AuthorizationDeniedError):
            enforce_role_assignment(actor, "u-1", Role.ADMIN)

    def test_admin_cannot_change_own_role_either(self) -> None:
        admin = user(Role.ADMIN, "admin-1")
        assert authorize_role_assignment(admin, "admin-1", Role.VIEWER).reason is (
            AuthorizationReason.SELF_ROLE_CHANGE
        )

    @pytest.mark.parametrize("bad", BAD_VALUES)
    def test_malformed_new_role_rejected(self, bad: object) -> None:
        admin = user(Role.ADMIN, "admin-1")
        assert authorize_role_assignment(admin, "u-2", bad).allowed is False
        with pytest.raises(InvalidRoleError):
            enforce_role_assignment(admin, "u-2", bad)

    @pytest.mark.parametrize("bad", [None, "", "a\nb", 5, b"u-2"])
    def test_malformed_target_rejected(self, bad: object) -> None:
        admin = user(Role.ADMIN, "admin-1")
        assert authorize_role_assignment(admin, bad, Role.VIEWER).reason is (
            AuthorizationReason.INVALID_TARGET
        )

    def test_missing_actor_is_unauthenticated(self) -> None:
        with pytest.raises(AuthenticationRequiredError):
            enforce_role_assignment(None, "u-2", Role.VIEWER)


# ------------------------------- HTTP -----------------------------------


@pytest.fixture
def http():
    """Build a small FastAPI app wired to a swappable trusted identity."""
    pytest.importorskip("fastapi")
    pytest.importorskip("httpx")
    from fastapi import Depends, FastAPI, HTTPException
    from fastapi.testclient import TestClient

    from rbac_siem.rbac import (
        get_current_user,
        register_exception_handlers,
        require_permission,
    )

    app = FastAPI()
    register_exception_handlers(app)
    identity: dict[str, object] = {"user": None}

    def trusted_identity() -> object:
        # Stand-in for the real authentication layer, test-only.
        return identity["user"]

    app.dependency_overrides[get_current_user] = trusted_identity

    @app.get("/dashboard")
    def dashboard(
        u: AuthenticatedUser = Depends(require_permission(Permission.VIEW_DASHBOARD)),
    ) -> dict[str, str]:
        return {"ok": u.user_id}

    @app.get("/system")
    def system(
        u: AuthenticatedUser = Depends(
            require_permission(Permission.VIEW_SYSTEM_CONFIG)
        ),
    ) -> dict[str, str]:
        return {"ok": u.user_id}

    @app.post("/firewall")
    def firewall(
        u: AuthenticatedUser = Depends(
            require_permission(Permission.MODIFY_FIREWALL_CONFIG)
        ),
    ) -> dict[str, str]:
        return {"ok": u.user_id}

    @app.put("/users/{target}/role")
    def set_role(
        target: str,
        body: dict[str, object],
        actor: object = Depends(trusted_identity),
    ) -> dict[str, str]:
        # `body["role"]` is untrusted input: it is only ever the *requested*
        # role, validated and authorized by the engine.
        try:
            role = enforce_role_assignment(actor, target, body.get("role"))
        except InvalidRoleError:
            raise HTTPException(status_code=422, detail="Invalid role") from None
        return {"role": role.value}

    # Unwired app: default get_current_user is left untouched.
    unwired = FastAPI()
    register_exception_handlers(unwired)

    @unwired.get("/dashboard")
    def unwired_dashboard(
        _: AuthenticatedUser = Depends(require_permission(Permission.VIEW_DASHBOARD)),
    ) -> dict[str, str]:
        return {"ok": "should never be reachable"}

    class Ctx:
        client = TestClient(app)
        unwired_client = TestClient(unwired)

        @staticmethod
        def login(role: Role | None, user_id: str = "u-1") -> None:
            identity["user"] = None if role is None else user(role, user_id)

        @staticmethod
        def set_raw(value: object) -> None:
            identity["user"] = value

    return Ctx


class TestHttp:
    def test_unauthenticated_is_401(self, http) -> None:
        http.login(None)
        response = http.client.get("/dashboard")
        assert response.status_code == 401
        assert response.json() == {"detail": "Authentication required"}

    def test_unwired_app_fails_closed(self, http) -> None:
        assert http.unwired_client.get("/dashboard").status_code == 401

    def test_forged_identity_object_is_401(self, http) -> None:
        http.set_raw({"user_id": "x", "role": "ADMIN"})
        assert http.client.get("/dashboard").status_code == 401

    def test_client_supplied_role_is_ignored(self, http) -> None:
        http.login(None)
        response = http.client.get(
            "/dashboard", headers={"X-Role": "ADMIN", "X-User": "admin"},
            params={"role": "ADMIN"},
        )
        assert response.status_code == 401

    def test_viewer_gets_dashboard_but_403_elsewhere(self, http) -> None:
        http.login(Role.VIEWER)
        assert http.client.get("/dashboard").status_code == 200
        forbidden = http.client.post("/firewall")
        assert forbidden.status_code == 403
        assert forbidden.json() == {"detail": "Access denied"}
        assert http.client.get("/system").status_code == 403

    def test_analyst_reads_system_but_cannot_modify_firewall(self, http) -> None:
        http.login(Role.ANALYST)
        assert http.client.get("/system").status_code == 200
        assert http.client.post("/firewall").status_code == 403

    def test_admin_can_modify_firewall(self, http) -> None:
        http.login(Role.ADMIN)
        assert http.client.post("/firewall").status_code == 200

    def test_error_bodies_do_not_leak_policy(self, http) -> None:
        http.login(Role.VIEWER)
        body = http.client.post("/firewall").text
        assert "MODIFY_FIREWALL_CONFIG" not in body and "VIEWER" not in body

    def test_self_promotion_over_http_is_403(self, http) -> None:
        http.login(Role.VIEWER, "mallory")
        response = http.client.put("/users/mallory/role", json={"role": "ADMIN"})
        assert response.status_code == 403

    def test_admin_self_change_is_403(self, http) -> None:
        http.login(Role.ADMIN, "admin-1")
        response = http.client.put("/users/admin-1/role", json={"role": "VIEWER"})
        assert response.status_code == 403

    def test_admin_assigns_other_user_role(self, http) -> None:
        http.login(Role.ADMIN, "admin-1")
        response = http.client.put("/users/u-2/role", json={"role": "ANALYST"})
        assert response.status_code == 200 and response.json() == {"role": "ANALYST"}

    def test_admin_with_malformed_role_gets_422(self, http) -> None:
        http.login(Role.ADMIN, "admin-1")
        for bad in ("admin", "SUPERUSER", None, 1, ["ADMIN"]):
            response = http.client.put("/users/u-2/role", json={"role": bad})
            assert response.status_code == 422

    def test_unknown_permission_fails_at_definition_time(self, http) -> None:
        from rbac_siem.rbac import require_permission

        with pytest.raises(InvalidPermissionError):
            require_permission("DELETE_EVERYTHING")
