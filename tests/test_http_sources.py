"""Rate-floor and open-PR index behaviour, without network access."""
import io
import json

import pytest

from ghsi import http, sources


class _Resp(io.BytesIO):
    def __init__(self, body, headers):
        super().__init__(json.dumps(body).encode())
        self.headers = headers

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False


def _serve(monkeypatch, tmp_path, headers, body=None):
    monkeypatch.setattr(http, "CACHE_DIR", tmp_path)
    monkeypatch.setattr(http.urllib.request, "urlopen", lambda req, timeout=30: _Resp(body or [], headers))


def test_search_bucket_does_not_trip_the_core_floor(monkeypatch, tmp_path):
    _serve(monkeypatch, tmp_path, {"x-ratelimit-remaining": "28", "x-ratelimit-resource": "search"}, {"items": []})
    assert http.get_json("https://api.github.com/search/issues?q=x", ttl=0) == {"items": []}


def test_core_bucket_below_floor_stops(monkeypatch, tmp_path):
    _serve(monkeypatch, tmp_path, {"x-ratelimit-remaining": "10", "x-ratelimit-resource": "core"})
    with pytest.raises(http.RateLimitLow):
        http.get_json("https://api.github.com/advisories", ttl=0)


def test_open_pr_index_keys_on_title_ghsa(monkeypatch):
    pages = [
        {"number": 1, "title": "[GHSA-26mh-57q7-jfvr] PraisonAI ...", "html_url": "u1"},
        {"number": 2, "title": "Bump something", "html_url": "u2"},
    ]
    monkeypatch.setattr(sources, "_OPEN_PR_INDEX", None)
    monkeypatch.setattr(sources, "get_json", lambda *a, **k: (pages, {}))
    assert [p["number"] for p in sources.open_prs_for("GHSA-26mh-57q7-jfvr")] == [1]
    assert sources.open_prs_for("GHSA-xxxx-xxxx-xxxx") == []


def test_fetch_package_rust_follows_the_seek_cursor(monkeypatch):
    pages = {
        "https://crates.io/api/v1/crates/serde/versions": {
            "versions": [{"num": "1.0.0", "yanked": False}, {"num": "1.0.1", "yanked": True}],
            "meta": {"next_page": "?seek=c2Vlay0x"},
        },
        "https://crates.io/api/v1/crates/serde/versions?seek=c2Vlay0x": {
            "versions": [{"num": "1.0.2", "yanked": False}],
            "meta": {"next_page": None},
        },
    }
    asked = []

    def fake_get_json(url, *a, **k):
        asked.append(url)
        return pages[url]

    monkeypatch.setattr(sources, "get_json", fake_get_json)
    info = sources.fetch_package("rust", "serde")
    assert info is not None
    assert info.ecosystem == "rust" and info.url == "https://crates.io/crates/serde"
    assert info.versions == ["1.0.0", "1.0.1", "1.0.2"]
    # A yanked crate version is unavailable, like a fully yanked PyPI release.
    assert info.unavailable == {"1.0.1"}
    assert asked == [
        "https://crates.io/api/v1/crates/serde/versions",
        "https://crates.io/api/v1/crates/serde/versions?seek=c2Vlay0x",
    ]


def test_fetch_package_rust_without_the_crate_is_none(monkeypatch):
    def missing(url, *a, **k):
        raise sources.NotFound(url)

    monkeypatch.setattr(sources, "get_json", missing)
    assert sources.fetch_package("rust", "no-such-crate-exists") is None


def test_rust_versions_use_semver_ordering():
    from ghsi import versions

    assert versions.KEYS["rust"] is versions.semver_key
    assert versions.semver_key("1.0.0-rc.1") < versions.semver_key("1.0.0")
    assert versions.semver_key("0.9.9") < versions.semver_key("0.10.0")


def test_scan_accepts_the_rust_ecosystem(capsys):
    from ghsi import cli

    with pytest.raises(SystemExit) as exc:
        cli.main(["scan", "--ecosystem", "rust", "--help"])
    assert exc.value.code == 0
    assert "rust" in capsys.readouterr().out
