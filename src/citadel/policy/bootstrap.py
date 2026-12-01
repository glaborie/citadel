"""Load the versioned OpenFGA model and its dev tuples. Idempotent.

    make policy-bootstrap

That runs the `policy-bootstrap` one-shot, which mounts the Keycloak admin
password for the length of the run. Reading it from the environment stopped
working when credentials left `Config.Env` (#221, #273), and the always-on api
must not hold a credential that can mint identities.

`policy/model.json` is generated from `policy/model.fga` by `make policy-model`
and committed, so the container never needs the OpenFGA CLI.
"""

from __future__ import annotations

import json
import os
import urllib.parse
import urllib.request
from collections.abc import Iterable
from pathlib import Path
from typing import Any, Final

from openfga_sdk.client.models import ClientTuple
from openfga_sdk.models.create_store_request import CreateStoreRequest
from openfga_sdk.models.write_authorization_model_request import WriteAuthorizationModelRequest
from openfga_sdk.sync import OpenFgaClient

from citadel.env import secret
from citadel.net import open_url
from citadel.policy import PolicyError, documents, load_catalog
from citadel.policy.catalog import ToolSpec
from citadel.policy.openfga import auth_headers, configuration, resolve_store_id

MODEL_PATH = Path(os.environ.get("CITADEL_POLICY_MODEL", "/app/policy/model.json"))
# The corpus the document tuples are derived from. Absent by default, so a
# deployment that never mounts it grants no document and runs keep the tenant
# tag alone.
KNOWLEDGE_DIR: Final = Path(os.environ.get("CITADEL_KNOWLEDGE_DIR", "/knowledge"))

# Dev tenants and their members. Usernames are resolved to Keycloak subs.
TENANTS: dict[str, list[str]] = {"lab-a": ["alice", "carol"], "lab-b": ["bob"]}


def _post_form(url: str, fields: dict[str, str]) -> dict[str, Any]:
    req = urllib.request.Request(
        url,
        data=urllib.parse.urlencode(fields).encode(),
        headers={"Content-Type": "application/x-www-form-urlencoded"},
    )
    with open_url(req, timeout=20) as r:
        payload: dict[str, Any] = json.loads(r.read())
    return payload


def _admin_get(base: str, path: str, token: str) -> Any:
    req = urllib.request.Request(f"{base}{path}", headers={"Authorization": f"Bearer {token}"})
    with open_url(req, timeout=20) as r:
        return json.loads(r.read())


def admin_token() -> str:
    base = os.environ.get("KEYCLOAK_ADMIN_URL", "http://keycloak:8080")
    realm = os.environ.get("KEYCLOAK_REALM", "citadel")
    out = _post_form(
        f"{base}/realms/master/protocol/openid-connect/token",
        {
            "grant_type": "password",
            "client_id": "admin-cli",
            "username": os.environ["KEYCLOAK_ADMIN_USER"],
            # Mounted as a file and named by KEYCLOAK_ADMIN_PASSWORD_FILE: a
            # password in Config.Env is readable through the socket proxy.
            "password": secret("KEYCLOAK_ADMIN_PASSWORD"),
        },
    )
    del realm
    return str(out["access_token"])


def user_id(username: str, token: str) -> str:
    base = os.environ.get("KEYCLOAK_ADMIN_URL", "http://keycloak:8080")
    realm = os.environ.get("KEYCLOAK_REALM", "citadel")
    users = _admin_get(base, f"/admin/realms/{realm}/users?username={username}&exact=true", token)
    if not users:
        raise PolicyError(f"user {username!r} does not exist; run scripts/bootstrap-identity.py")
    return str(users[0]["id"])


def sub_ids() -> dict[str, str]:
    """Every dev username's Keycloak sub, which is what a tuple names.

    Shared with `citadel.policy.drift`, so the expected tuple set is built one
    way whether it is written (`make policy-bootstrap`) or compared
    (`make policy-drift`).
    """
    token = admin_token()
    return {user: user_id(user, token) for members in TENANTS.values() for user in members}


def tool_tuples(tenant: str, tools: dict[str, ToolSpec]) -> list[ClientTuple]:
    """The agent and tool objects one tenant owns, as the catalog declares them."""
    out: list[ClientTuple] = []
    for agent in sorted({spec.agent for spec in tools.values()}):
        out.append(
            ClientTuple(
                user=f"tenant:{tenant}", relation="tenant", object=f"agent:{tenant}/{agent}"
            )
        )
    for name, spec in tools.items():
        tool_object = f"tool:{tenant}/{name}"
        out.append(
            ClientTuple(user=f"tenant:{tenant}", relation="tenant", object=tool_object)
        )
        out.append(
            ClientTuple(user=f"agent:{tenant}/{spec.agent}", relation="agent", object=tool_object)
        )
    return out


def tuples_for(sub_ids: dict[str, str]) -> list[ClientTuple]:
    tools = load_catalog()
    out: list[ClientTuple] = []
    for tenant, members in TENANTS.items():
        for username in members:
            out.append(
                ClientTuple(
                    user=f"user:{sub_ids[username]}", relation="member", object=f"tenant:{tenant}"
                )
            )
        out.extend(tool_tuples(tenant, tools))
    # Documents are corpus-derived, not catalog-derived: an ingested file is one
    # object, and the tenant that ingests it may read it (ADR-030 decision 2).
    out.extend(document_tuples())
    return out


def document_tuples(root: Path = KNOWLEDGE_DIR) -> list[ClientTuple]:
    """One `document` object per corpus file, readable by the dev tenants.

    The walk is the ingest's own, so a URI here is byte-identical to the
    `doc:<uri>` tag `retrieval/ingest.py` writes on every chunk. Granting to the
    tenant keeps today's retrieval semantics; a `reader` tuple for one user is
    what separates two people with equal roles and different documents, and that
    difference is the cache partition.

    No corpus mounted means no tuple: the set stays the tenant tag, exactly as
    before the relation existed. Fail-closed, not fail-open.
    """
    if not root.exists():
        return []
    return [
        ClientTuple(user=f"tenant:{tenant}", relation="tenant", object=documents.object_id(uri))
        for uri in _document_uris(root)
        for tenant in TENANTS
    ]


def _document_uris(root: Path) -> list[str]:
    """The corpus URIs, minus dotfiles: repository furniture is not a document."""
    from citadel.retrieval.ingest import filesystem

    return [
        document.source_uri
        for document in filesystem(root)
        if not Path(document.source_uri.removeprefix("fs:")).name.startswith(".")
    ]


def tuple_keys(page: dict[str, Any]) -> set[tuple[str, str, str]]:
    """The (user, relation, object) triples in one `/read` page."""
    return {
        (item["key"]["user"], item["key"]["relation"], item["key"]["object"])
        for item in page.get("tuples", [])
    }


def new_tuples(
    desired: Iterable[ClientTuple], existing: set[tuple[str, str, str]]
) -> list[ClientTuple]:
    """The tuples the store does not hold yet.

    OpenFGA refuses a write that repeats an existing tuple, so an idempotent
    bootstrap has to ask rather than assume (#273).
    """
    return [t for t in desired if (t.user, t.relation, t.object) not in existing]


def existing_tuples(api_url: str, store_id: str) -> set[tuple[str, str, str]]:
    """Every tuple in the store, following the continuation token."""
    found: set[tuple[str, str, str]] = set()
    token = ""
    while True:
        body: dict[str, Any] = {"page_size": 100}
        if token:
            body["continuation_token"] = token
        req = urllib.request.Request(
            f"{api_url}/stores/{store_id}/read",
            data=json.dumps(body).encode(),
            headers={"Content-Type": "application/json", **auth_headers()},
            method="POST",
        )
        with open_url(req, timeout=20) as r:
            page: dict[str, Any] = json.loads(r.read())
        found |= tuple_keys(page)
        token = page.get("continuation_token") or ""
        if not token:
            return found


def main() -> int:
    api_url = os.environ.get("OPENFGA_API_URL", "http://openfga:8080")
    store_name = os.environ.get("OPENFGA_STORE_NAME", "citadel")

    model = json.loads(MODEL_PATH.read_text(encoding="utf-8"))

    subs = sub_ids()

    bootstrap = OpenFgaClient(configuration(api_url))
    try:
        resolve_store_id(api_url, store_name)
        print(f"store {store_name!r} already exists")
    except PolicyError:
        bootstrap.create_store(CreateStoreRequest(name=store_name))  # type: ignore[no-untyped-call]
        print(f"created store {store_name!r}")

    store_id = resolve_store_id(api_url, store_name)
    client = OpenFgaClient(configuration(api_url, store_id))

    written = client.write_authorization_model(
        WriteAuthorizationModelRequest(  # type: ignore[no-untyped-call]
            schema_version=model["schema_version"],
            type_definitions=model["type_definitions"],
        )
    )
    print(f"wrote authorization model {written.authorization_model_id}")

    desired = tuples_for(subs)
    missing = new_tuples(desired, existing_tuples(api_url, store_id))
    if missing:
        client.write_tuples(missing)
    print(
        f"wrote {len(missing)} tuples "
        f"({len(desired) - len(missing)} of {len(desired)} already present)"
    )

    print(f"OPENFGA_STORE_ID={store_id}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
