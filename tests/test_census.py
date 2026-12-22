from ghsi.census import gaps_for_advisory, generic_key, in_events, key_for, machine_affected, parse_display


def adv(entries, gid="GHSA-test-0000-0000"):
    return {"id": gid, "published": "2026-10-01T00:00:00Z", "database_specific": {"severity": "HIGH"},
            "affected": entries}


def entry(eco, name, events, display=None):
    e = {"package": {"ecosystem": eco, "name": name}, "ranges": [{"type": "ECOSYSTEM", "events": events}]}
    if display:
        e["database_specific"] = {"last_known_affected_version_range": display}
    return e


def test_stale_display_leaves_releases_out():
    a = adv([entry("npm", "music-metadata", [{"introduced": "0"}, {"fixed": "11.16.0"}], "<= 11.12.3")])
    vs = {("npm", "music-metadata"): ["11.12.3", "11.13.0", "11.14.0", "11.15.0", "11.16.0", "11.16.1"]}
    [g] = gaps_for_advisory(a, vs)
    assert g.gap_versions == ["11.13.0", "11.14.0", "11.15.0"]


def test_accurate_display_has_no_gap():
    a = adv([entry("npm", "x", [{"introduced": "0"}, {"fixed": "1.2.0"}], "<= 1.1.9")])
    assert gaps_for_advisory(a, {("npm", "x"): ["1.1.8", "1.1.9", "1.2.0"]}) == []


def test_entry_without_display_field_is_skipped():
    a = adv([entry("npm", "x", [{"introduced": "0"}, {"fixed": "2.0.0"}])])
    assert gaps_for_advisory(a, {("npm", "x"): ["1.0.0", "1.5.0", "2.0.0"]}) == []


def test_prereleases_are_ignored():
    a = adv([entry("npm", "x", [{"introduced": "0"}, {"fixed": "2.0.0"}], "<= 1.0.0")])
    assert gaps_for_advisory(a, {("npm", "x"): ["1.0.0", "2.0.0-beta.1", "2.0.0"]}) == []


def test_sibling_entry_display_covers_the_release():
    # Two maintenance lines: a release shown by either entry is not a gap.
    a = adv([
        entry("npm", "x", [{"introduced": "0"}, {"fixed": "1.5.0"}], "<= 1.4.0"),
        entry("npm", "x", [{"introduced": "2.0.0"}, {"fixed": "2.3.0"}], ">= 2.0.0, <= 2.2.0"),
    ])
    vs = {("npm", "x"): ["1.4.0", "1.4.1", "1.5.0", "2.0.0", "2.2.0", "2.3.0"]}
    [g] = gaps_for_advisory(a, vs)
    assert g.gap_versions == ["1.4.1"]


def test_last_affected_event():
    a = adv([entry("crates.io", "x", [{"introduced": "0.8.8"}, {"last_affected": "0.8.41"}], "< 0.8.41")])
    [g] = gaps_for_advisory(a, {("crates.io", "x"): ["0.8.7", "0.8.40", "0.8.41"]})
    assert g.gap_versions == ["0.8.41"]


def test_pypi_uses_pep440_and_strict_less_than():
    a = adv([entry("PyPI", "homeassistant", [{"introduced": "0"}, {"fixed": "2026.2.3"}], "< 2026.2.2")])
    [g] = gaps_for_advisory(a, {("PyPI", "homeassistant"): ["2026.2.1", "2026.2.2", "2026.2.3", "2026.3.0b1"]})
    assert g.gap_versions == ["2026.2.2"]


def test_generic_versions_packagist_style():
    assert generic_key("v8.6.1") < generic_key("8.6.2")
    assert generic_key("1.2.0") == generic_key("1.2")
    assert generic_key("1.2.3.rc1").is_prerelease
    assert generic_key("dev-main") is None
    a = adv([entry("Packagist", "snipe/snipe-it", [{"introduced": "0"}, {"fixed": "8.6.2"}], "<= 8.6.0")])
    [g] = gaps_for_advisory(a, {("Packagist", "snipe/snipe-it"): ["v8.6.0", "v8.6.1", "v8.6.2", "dev-master"]})
    assert g.gap_versions == ["v8.6.1"]


def test_parse_display():
    assert parse_display(">= 0.0.1, <= 11.15.0") == [(">=", "0.0.1"), ("<=", "11.15.0")]
    assert parse_display("= 1.4.0") == [("=", "1.4.0")]


def test_open_range_without_fix_is_not_a_gap():
    a = adv([entry("npm", "x", [{"introduced": "0"}], "< 1.0.0")])
    assert gaps_for_advisory(a, {("npm", "x"): ["0.9.0", "1.0.0", "2.0.0"]}) == []


def test_composer_patch_suffix_sorts_after_release():
    assert generic_key("4.0.5-p1") > generic_key("4.0.5")
    assert generic_key("4.0.5-p1") < generic_key("4.0.6")
    a = adv([entry("Packagist", "ec-cube/ec-cube", [{"introduced": "0"}, {"fixed": "4.0.6"}], "<= 4.0.5-p1")])
    assert gaps_for_advisory(a, {("Packagist", "ec-cube/ec-cube"): ["4.0.5", "4.0.5-p1", "4.0.6"]}) == []


def test_go_pseudo_version_display_is_skipped():
    a = adv([entry("Go", "example.com/m", [{"introduced": "0"}, {"fixed": "1.2.0"}],
                   "< 1.0.1-0.20251028000919-d3ed703dc833")])
    assert gaps_for_advisory(a, {("Go", "example.com/m"): ["v1.0.0", "v1.1.0", "v1.2.0"]}) == []


def test_events_out_of_order_are_sorted_like_osv():
    # PYSEC-2020-135 writes the 2.3 range before the 2.2 one; OSV sorts the events first.
    k = key_for("PyPI")
    ev = [{"introduced": "2.3.0"}, {"fixed": "2.3.1"}, {"introduced": "2.2.0"}, {"fixed": "2.2.1"}]
    assert [in_events(k, k(v), ev) for v in ("2.1.0", "2.2.0", "2.2.1", "2.3.0", "2.3.1")] == [False, True, False, True, False]


def test_explicit_versions_count_as_affected():
    k = key_for("PyPI")
    e = {"ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "1.0"}]}], "versions": ["1.5"]}
    assert machine_affected(k, k("1.5"), e) is True
    assert machine_affected(k, k("1.6"), e) is False
