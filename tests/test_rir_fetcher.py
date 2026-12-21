import pytest
import requests

from cidre.cidrs import rir_fetcher
from cidre.cidrs.rir_fetcher import RirFetcher, RirFetchError


class FakeResponse:
    def __init__(self, text: str, status: int = 200):
        self.text = text
        self.status_code = status

    def raise_for_status(self):
        if self.status_code >= 400:
            raise requests.HTTPError(f"{self.status_code}")


SAMPLE = {
    "afrinic": "afrinic|ZA|ipv4|41.0.0.0|256|20080101|allocated|x\n",
    "apnic": "apnic|JP|ipv4|1.0.16.0|256|20110412|allocated|x\n",
    "arin": "arin|US|ipv4|3.0.0.0|256|19880223|assigned|x\n",
    "lacnic": "lacnic|BR|ipv4|45.4.0.0|256|20150901|allocated|x\n",
    "ripencc": "ripencc|DE|ipv4|2.160.0.0|256|20100101|allocated|x\n"
    "ripencc|ZA|ipv4|5.0.0.0|256|20100101|allocated|x\n",
}


def _url_to_registry(url: str) -> str:
    return next(name for name, u in rir_fetcher.RIRS.items() if u == url)


def test_fetch_all_registries_succeed(monkeypatch):
    monkeypatch.setattr(
        requests, "get", lambda url, **kw: FakeResponse(SAMPLE[_url_to_registry(url)])
    )

    cidrs = RirFetcher(merge=True, proxy=None).fetch()

    assert {"ZA", "JP", "US", "BR", "DE"} <= set(cidrs)
    assert [str(c) for c in cidrs["ZA"]["ipv4"]] == ["5.0.0.0/24", "41.0.0.0/24"]


@pytest.mark.parametrize(
    "failure",
    [
        lambda: (_ for _ in ()).throw(requests.ConnectionError("boom")),
        lambda: FakeResponse("", status=503),
        lambda: FakeResponse(""),
    ],
    ids=["connection-error", "http-503", "empty-body"],
)
def test_fetch_raises_when_any_registry_fails(monkeypatch, failure):
    def fake_get(url, **kw):
        if _url_to_registry(url) == "afrinic":
            return failure()
        return FakeResponse(SAMPLE[_url_to_registry(url)])

    monkeypatch.setattr(requests, "get", fake_get)

    with pytest.raises(RirFetchError, match="afrinic"):
        RirFetcher(merge=True, proxy=None).fetch()


def test_proxy_is_used_for_https(monkeypatch):
    seen = []

    def fake_get(url, **kw):
        seen.append(kw.get("proxies"))
        return FakeResponse(SAMPLE[_url_to_registry(url)])

    monkeypatch.setattr(requests, "get", fake_get)

    RirFetcher(merge=False, proxy="http://proxy:8080").fetch()

    assert all(url.startswith("https://") for url in rir_fetcher.RIRS.values())
    assert all(p and p.get("https") == "http://proxy:8080" for p in seen)


def test_empty_proxy_means_no_proxy(monkeypatch):
    seen = []

    def fake_get(url, **kw):
        seen.append(kw.get("proxies"))
        return FakeResponse(SAMPLE[_url_to_registry(url)])

    monkeypatch.setattr(requests, "get", fake_get)

    # The workflow passes `--proxy "$PROXY"`, which is "" when the secret is unset.
    RirFetcher(merge=False, proxy="").fetch()

    assert seen and all(p is None for p in seen)
