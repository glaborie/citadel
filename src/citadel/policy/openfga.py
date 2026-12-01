"""OpenFGA client construction and store resolution.

The server runs with `authn.method: preshared` (#238), so every caller has to
present the key. It reaches the process through `citadel.env.secret()`, which
means a mounted file rather than `Config.Env`.
"""

from __future__ import annotations

from typing import Any, Final

from openfga_sdk.client.models import ClientCheckRequest
from openfga_sdk.client.models.list_objects_request import ClientListObjectsRequest
from openfga_sdk.sync import OpenFgaClient

from citadel.env import bearer_header
from citadel.policy import PolicyError, documents
from citadel.policy.authorize import POLICY_USER_PREFIX

TOKEN_ENV: Final = "CITADEL_OPENFGA_API_TOKEN"


class OpenFgaChecker:
    def __init__(self, client: OpenFgaClient) -> None:
        self._client = client

    def can_call(self, *, user: str, obj: str) -> bool:
        return self._check(user=user, relation="can_call", obj=obj)

    def can_approve(self, *, agent: str, obj: str) -> bool:
        return self._check(user=agent, relation="can_approve", obj=obj)

    def readable_documents(self, *, user: str) -> list[str]:
        """The document URIs `can_read` resolves to for this user.

        Returns bare corpus URIs (`fs:runbooks/x.md`), the same string the chunks
        carry as `doc:<uri>`, so the run's tag set and the retrieval filter agree.
        A failed read raises: an empty list would silently narrow what a run may
        see, which is a policy decision nobody made.
        """
        try:
            response: Any = self._client.list_objects(
                ClientListObjectsRequest(
                    user=f"{POLICY_USER_PREFIX}{user}",
                    relation="can_read",
                    type="document",
                )
            )
        except Exception as exc:  # noqa: BLE001 - a read that fails must not widen
            raise PolicyError(f"openfga list-objects failed: {exc}") from exc
        objects: list[str] = list(getattr(response, "objects", None) or [])
        return sorted(documents.uri_of(name) for name in objects)

    def _check(self, *, user: str, relation: str, obj: str) -> bool:
        try:
            response: Any = self._client.check(
                ClientCheckRequest(user=user, relation=relation, object=obj)
            )
        except Exception as exc:  # noqa: BLE001 - transport errors must not allow
            raise PolicyError(f"openfga check failed: {exc}") from exc
        return bool(response.allowed)


def auth_headers() -> dict[str, str]:
    """The bearer header that satisfies the server's pre-shared check.

    The SDK and the two raw `/read` and `/authorization-models` calls use the
    same header, so a caller cannot authenticate through one path and not the
    other.
    """
    return bearer_header(TOKEN_ENV)


def configuration(api_url: str, store_id: str | None = None) -> Any:
    from openfga_sdk.client.configuration import ClientConfiguration

    return ClientConfiguration(api_url=api_url, store_id=store_id, headers=auth_headers())


def resolve_store_id(api_url: str, store_name: str) -> str:
    """Find the store by name so nothing has to be copied into config."""
    client = OpenFgaClient(configuration(api_url))
    try:
        response = client.list_stores()
    except Exception as exc:  # noqa: BLE001
        raise PolicyError(f"cannot list openfga stores: {exc}") from exc
    for store in response.stores or []:
        if store.name == store_name:
            return str(store.id)
    raise PolicyError(f"openfga store {store_name!r} does not exist; run the policy bootstrap")


def build_checker(api_url: str, store_name: str) -> OpenFgaChecker:
    return OpenFgaChecker(
        OpenFgaClient(configuration(api_url, resolve_store_id(api_url, store_name)))
    )
