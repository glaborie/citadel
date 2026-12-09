"""The worker's own calls to SearXNG and the fetcher.

`test_research_tools.py` stubs this module out to test the gates above it, so
nothing exercised the code that actually opens the two internal services. These
are its request shapes and its failure branches: a refused target is a denial,
everything else is a failure, and both are text an operator can act on.
"""

from __future__ import annotations

import io
import json
import urllib.error
from email.message import Message
from typing import Any
from urllib.request import Request

import pytest

from citadel.research import client

BASE = "http://research.internal"


class Reply:
    """An opener double: records the request, answers with one fixed body."""

    def __init__(self, body: Any = b"") -> None:
        self.payload = json.dumps(body).encode() if not isinstance(body, bytes) else body
        self.request: Any = None
        self.limits: list[int] = []

    def __call__(self, request: Request, timeout: Any = None) -> Reply:
        self.request = request
        return self

    def __enter__(self) -> Reply:
        return self

    def __exit__(self, *_: Any) -> None:
        return None

    def read(self, limit: int = -1) -> bytes:
        self.limits.append(limit)
        return self.payload


def rejects(exc: BaseException) -> Any:
    def opener(_request: Request, timeout: Any = None) -> Reply:
        raise exc

    return opener


def http_error(code: int, body: bytes = b"") -> urllib.error.HTTPError:
    return urllib.error.HTTPError(BASE, code, "boom", Message(), io.BytesIO(body))


def result(url: str, title: str = "t", content: str = "c") -> dict[str, str]:
    return {"url": url, "title": title, "content": content}


def test_a_search_renders_numbered_results() -> None:
    opener = Reply(
        {"results": [result("https://a.test/x", "A", "first"), result("http://b.test/")]}
    )

    text = client.search_web("probe", base_url=BASE, opener=opener)

    assert text.splitlines()[0] == "[1] A"
    assert "https://a.test/x" in text
    assert "[2] t" in text


def test_a_search_asks_searxng_for_json_over_get() -> None:
    opener = Reply({"results": [result("https://a.test/x")]})

    client.search_web("checkout probe", base_url=BASE, opener=opener)

    assert opener.request.get_method() == "GET"
    assert "/search?" in opener.request.full_url
    assert "q=checkout+probe" in opener.request.full_url
    assert "format=json" in opener.request.full_url
    assert "safesearch=1" in opener.request.full_url


def test_a_result_that_is_not_a_web_link_is_dropped() -> None:
    """The model only ever sees a URL the fetcher would be allowed to open."""
    opener = Reply({"results": [result("javascript:alert(1)"), result("file:///etc/passwd")]})

    assert client.search_web("q", base_url=BASE, opener=opener) == "no results"


def test_a_result_that_is_not_an_object_is_dropped() -> None:
    opener = Reply({"results": ["https://a.test/x"]})

    assert client.search_web("q", base_url=BASE, opener=opener) == "no results"


def test_the_result_list_is_capped_at_ten() -> None:
    opener = Reply({"results": [result(f"https://a.test/{n}") for n in range(40)]})

    assert client.search_web("q", base_url=BASE, limit=99, opener=opener).count("\n\n") == 9


def test_a_zero_limit_still_shows_one_result() -> None:
    """A caller passing 0 gets a list, not a silent "no results"."""
    opener = Reply({"results": [result("https://a.test/x")]})

    assert client.search_web("q", base_url=BASE, limit=0, opener=opener).startswith("[1]")


def test_an_answer_without_a_result_list_is_an_error() -> None:
    with pytest.raises(client.ResearchError, match="no result list"):
        client.search_web("q", base_url=BASE, opener=Reply({"nope": []}))

    with pytest.raises(client.ResearchError, match="no result list"):
        client.search_web("q", base_url=BASE, opener=Reply(["not", "an", "object"]))


def test_the_response_body_is_read_with_the_byte_cap() -> None:
    opener = Reply({"results": []})

    client.search_web("q", base_url=BASE, opener=opener)

    assert opener.limits == [client.MAX_RESPONSE_BYTES]


def test_a_search_status_is_a_failure_naming_the_code() -> None:
    with pytest.raises(client.ResearchError, match="HTTP 429"):
        client.search_web("q", base_url=BASE, opener=rejects(http_error(429)))


@pytest.mark.parametrize("exc", [urllib.error.URLError("refused"), TimeoutError()])
def test_a_search_transport_failure_is_a_failure(exc: BaseException) -> None:
    with pytest.raises(client.ResearchError, match="did not answer"):
        client.search_web("q", base_url=BASE, opener=rejects(exc))


def test_a_fetch_posts_the_url_as_json() -> None:
    opener = Reply({"url": "https://a.test/x", "text": "page"})

    page = client.fetch_page("https://a.test/x", base_url=BASE, opener=opener)

    assert page["text"] == "page"
    assert opener.request.get_method() == "POST"
    assert json.loads(opener.request.data) == {"url": "https://a.test/x"}
    assert opener.request.full_url == f"{BASE}/fetch"


@pytest.mark.parametrize("code", [400, 422])
def test_a_refused_target_is_a_denial_carrying_the_detail(code: int) -> None:
    """A refusal is the fetcher's verdict on the URL, not a transient failure."""
    opener = rejects(http_error(code, json.dumps({"detail": "127.0.0.1 is not global"}).encode()))

    with pytest.raises(client.ResearchRefused, match="127.0.0.1 is not global"):
        client.fetch_page("http://127.0.0.1/", base_url=BASE, opener=opener)


@pytest.mark.parametrize("body", [b"upstream said no", b"[]"])
def test_a_refused_target_without_a_json_detail_still_says_something(body: bytes) -> None:
    """A non-JSON or detail-less refusal body still produces a readable reason."""
    with pytest.raises(client.ResearchRefused, match="upstream said no|refused the target"):
        client.fetch_page("http://127.0.0.1/", base_url=BASE, opener=rejects(http_error(400, body)))


def test_another_fetch_status_is_a_failure_not_a_denial() -> None:
    opener = rejects(http_error(503, json.dumps({"detail": "overloaded"}).encode()))

    with pytest.raises(client.ResearchError, match="HTTP 503 overloaded") as caught:
        client.fetch_page("https://a.test/x", base_url=BASE, opener=opener)

    assert not isinstance(caught.value, client.ResearchRefused)


def test_a_fetch_transport_failure_is_a_failure() -> None:
    with pytest.raises(client.ResearchError, match="did not answer"):
        client.fetch_page("https://a.test/x", base_url=BASE, opener=rejects(TimeoutError()))


@pytest.mark.parametrize(
    "body", [{"url": "https://a.test/x"}, {"text": "page"}, {"text": 1, "url": ""}]
)
def test_a_fetch_answer_has_to_be_a_page(body: Any) -> None:
    with pytest.raises(client.ResearchError, match="no page text"):
        client.fetch_page("https://a.test/x", base_url=BASE, opener=Reply(body))


def test_a_fetch_answer_that_is_not_an_object_is_an_error() -> None:
    with pytest.raises(client.ResearchError, match="no object"):
        client.fetch_page("https://a.test/x", base_url=BASE, opener=Reply(["page"]))
