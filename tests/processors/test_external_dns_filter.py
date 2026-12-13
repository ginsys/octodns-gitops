"""Tests for processors/external_dns_filter.py"""

import pytest

from octodns_gitops.processors.external_dns_filter import ExternalDnsFilter


# Mock record and zone classes for testing
class MockRecord:
    def __init__(
        self, name: str, _type: str, values: list[str] | None = None, ttl: int = 3600
    ):
        self.name = name
        self._type = _type
        self.values = values or []
        self.ttl = ttl

    def __hash__(self):
        return hash((self.name, self._type, tuple(self.values)))

    def __eq__(self, other):
        return (
            self.name == other.name
            and self._type == other._type
            and self.values == other.values
        )


class MockZone:
    def __init__(self, name: str, records: list[MockRecord] | None = None):
        self.name = name
        self._records = set(records or [])

    @property
    def records(self):
        return self._records

    def add_record(self, record, replace=False):
        self._records.add(record)

    def remove_record(self, record):
        self._records.discard(record)


class TestInit:
    """Tests for ExternalDnsFilter initialization."""

    def test_default_values(self):
        """Should use default txt_prefix='extdns-'."""
        f = ExternalDnsFilter("test")
        assert f.txt_prefix == "extdns-"
        assert f.owner_id is None

    def test_custom_values(self):
        """Should accept custom txt_prefix and owner_id."""
        f = ExternalDnsFilter(
            "test",
            txt_prefix="mydns-",
            owner_id="my-cluster",
        )
        assert f.txt_prefix == "mydns-"
        assert f.owner_id == "my-cluster"


class TestParseTxtName:
    """Tests for _parse_txt_name()."""

    @pytest.fixture
    def filter_instance(self):
        return ExternalDnsFilter("test")

    def test_non_matching_prefix(self, filter_instance):
        """'otherprefixwww' should return (None, None)."""
        result = filter_instance._parse_txt_name("otherprefixwww", "example.com.")
        assert result == (None, None)

    # New format tests (dot separator)
    def test_subdomain_a_record_dot(self, filter_instance):
        """'extdns-a.www' should return ('www', 'A')."""
        result = filter_instance._parse_txt_name("extdns-a.www", "example.com.")
        assert result == ("www", "A")

    def test_subdomain_aaaa_record_dot(self, filter_instance):
        """'extdns-aaaa.www' should return ('www', 'AAAA')."""
        result = filter_instance._parse_txt_name("extdns-aaaa.www", "example.com.")
        assert result == ("www", "AAAA")

    def test_subdomain_cname_record_dot(self, filter_instance):
        """'extdns-cname.api' should return ('api', 'CNAME')."""
        result = filter_instance._parse_txt_name("extdns-cname.api", "example.com.")
        assert result == ("api", "CNAME")

    def test_subdomain_txt_record_dot(self, filter_instance):
        """'extdns-txt.spf' should return ('spf', 'TXT')."""
        result = filter_instance._parse_txt_name("extdns-txt.spf", "example.com.")
        assert result == ("spf", "TXT")

    def test_apex_new_format(self, filter_instance):
        """'extdns-a' (no hostname) should return ('', 'A')."""
        result = filter_instance._parse_txt_name("extdns-a", "example.com.")
        assert result == ("", "A")

    def test_apex_cname_new_format(self, filter_instance):
        """'extdns-cname' (apex CNAME) should return ('', 'CNAME')."""
        result = filter_instance._parse_txt_name("extdns-cname", "example.com.")
        assert result == ("", "CNAME")

    def test_any_record_type(self, filter_instance):
        """Parser should handle any DNS record type dynamically."""
        result = filter_instance._parse_txt_name("extdns-srv.service", "example.com.")
        assert result == ("service", "SRV")

    def test_nested_subdomain_dot(self, filter_instance):
        """'extdns-a.api.v1' should return ('api.v1', 'A')."""
        result = filter_instance._parse_txt_name("extdns-a.api.v1", "example.com.")
        assert result == ("api.v1", "A")

    # Old format tests (dash separator) - backward compatibility
    def test_old_dash_format_subdomain(self, filter_instance):
        """'extdns-a-www' (old format) should still work."""
        result = filter_instance._parse_txt_name("extdns-a-www", "example.com.")
        assert result == ("www", "A")

    def test_old_dash_format_cname(self, filter_instance):
        """'extdns-cname-api' (old format) should still work."""
        result = filter_instance._parse_txt_name("extdns-cname-api", "example.com.")
        assert result == ("api", "CNAME")

    def test_old_dash_format_apex(self, filter_instance):
        """'extdns-a-example.com' for zone 'example.com.' should return ('', 'A')."""
        result = filter_instance._parse_txt_name("extdns-a-example.com", "example.com.")
        assert result == ("", "A")

    def test_old_dash_format_nested(self, filter_instance):
        """'extdns-a-api.v1' (old format) should return ('api.v1', 'A')."""
        result = filter_instance._parse_txt_name("extdns-a-api.v1", "example.com.")
        assert result == ("api.v1", "A")

    def test_custom_txt_prefix(self):
        """Custom txt_prefix='mydns-' should work."""
        f = ExternalDnsFilter("test", txt_prefix="mydns-")
        result = f._parse_txt_name("mydns-a.www", "example.com.")
        assert result == ("www", "A")


class TestIsExternalDnsTxt:
    """Tests for _is_external_dns_txt()."""

    @pytest.fixture
    def filter_instance(self):
        return ExternalDnsFilter("test")

    def test_non_txt_record(self, filter_instance):
        """A record should return (False, None, None)."""
        record = MockRecord("www", "A", ["1.2.3.4"])
        result = filter_instance._is_external_dns_txt(record, "example.com.")
        assert result == (False, None, None)

    def test_unrelated_txt(self, filter_instance):
        """TXT without heritage should return (False, None, None)."""
        record = MockRecord("extdns-a.www", "TXT", ["some-other-value"])
        result = filter_instance._is_external_dns_txt(record, "example.com.")
        assert result == (False, None, None)

    def test_with_heritage(self, filter_instance):
        """TXT with heritage=external-dns should return (True, name, type)."""
        record = MockRecord(
            "extdns-a.www", "TXT", ["heritage=external-dns,external-dns/owner=default"]
        )
        result = filter_instance._is_external_dns_txt(record, "example.com.")
        assert result == (True, "www", "A")

    def test_any_owner_when_not_configured(self, filter_instance):
        """Any owner_id should match when owner_id=None."""
        record = MockRecord(
            "extdns-a.www", "TXT", ["heritage=external-dns,external-dns/owner=any-owner"]
        )
        result = filter_instance._is_external_dns_txt(record, "example.com.")
        assert result == (True, "www", "A")

    def test_matching_owner_id(self):
        """Matching owner_id should return True."""
        f = ExternalDnsFilter("test", owner_id="my-cluster")
        record = MockRecord(
            "extdns-a.www",
            "TXT",
            ["heritage=external-dns,external-dns/owner=my-cluster"],
        )
        result = f._is_external_dns_txt(record, "example.com.")
        assert result == (True, "www", "A")

    def test_non_matching_owner_id(self):
        """Non-matching owner_id should return False."""
        f = ExternalDnsFilter("test", owner_id="my-cluster")
        record = MockRecord(
            "extdns-a.www",
            "TXT",
            ["heritage=external-dns,external-dns/owner=other-cluster"],
        )
        result = f._is_external_dns_txt(record, "example.com.")
        assert result == (False, None, None)

    def test_checks_all_values(self, filter_instance):
        """Should check all TXT values, not just first."""
        record = MockRecord(
            "extdns-a.www",
            "TXT",
            ["some-other-value", "heritage=external-dns,external-dns/owner=default"],
        )
        result = filter_instance._is_external_dns_txt(record, "example.com.")
        assert result == (True, "www", "A")

    def test_returns_correct_type(self, filter_instance):
        """Should return correct DNS record type from marker."""
        record_a = MockRecord("extdns-a.www", "TXT", ["heritage=external-dns"])
        record_cname = MockRecord("extdns-cname.www", "TXT", ["heritage=external-dns"])
        record_aaaa = MockRecord("extdns-aaaa.www", "TXT", ["heritage=external-dns"])

        assert filter_instance._is_external_dns_txt(record_a, "example.com.") == (
            True,
            "www",
            "A",
        )
        assert filter_instance._is_external_dns_txt(record_cname, "example.com.") == (
            True,
            "www",
            "CNAME",
        )
        assert filter_instance._is_external_dns_txt(record_aaaa, "example.com.") == (
            True,
            "www",
            "AAAA",
        )


class TestFilterTxtValues:
    """Tests for _filter_txt_values()."""

    @pytest.fixture
    def filter_instance(self):
        return ExternalDnsFilter("test")

    def test_removes_heritage_value(self, filter_instance):
        """Single heritage value should trigger modification."""
        zone = MockZone(
            "example.com.",
            [MockRecord("txt", "TXT", ["heritage=external-dns", "other-value"])],
        )

        count = filter_instance._filter_txt_values(zone)
        assert count == 1

    def test_preserves_non_heritage_values(self, filter_instance):
        """Non-heritage values should be preserved."""
        zone = MockZone(
            "example.com.",
            [MockRecord("spf", "TXT", ["v=spf1 include:example.com ~all"])],
        )

        count = filter_instance._filter_txt_values(zone)
        assert count == 0
        assert len(zone.records) == 1

    def test_returns_count(self, filter_instance):
        """Should return modification count."""
        zone = MockZone(
            "example.com.",
            [
                MockRecord("txt1", "TXT", ["heritage=external-dns", "keep"]),
                MockRecord("txt2", "TXT", ["heritage=external-dns", "also-keep"]),
                MockRecord("txt3", "TXT", ["no-heritage"]),
            ],
        )

        count = filter_instance._filter_txt_values(zone)
        assert count == 2

    def test_all_heritage_not_modified(self, filter_instance):
        """Record with only heritage values should not be modified here."""
        zone = MockZone(
            "example.com.", [MockRecord("txt", "TXT", ["heritage=external-dns"])]
        )

        count = filter_instance._filter_txt_values(zone)
        # No modification because no non-heritage values remain
        assert count == 0


class TestProcessTargetZone:
    """Tests for process_target_zone()."""

    @pytest.fixture
    def filter_instance(self):
        return ExternalDnsFilter("test")

    def test_removes_txt_markers(self, filter_instance):
        """External-dns TXT markers should be removed."""
        zone = MockZone(
            "example.com.",
            [
                MockRecord("extdns-a.www", "TXT", ["heritage=external-dns"]),
                MockRecord("www", "A", ["1.2.3.4"]),
            ],
        )

        result = filter_instance.process_target_zone(zone, None)

        record_names = [r.name for r in result.records]
        assert "extdns-a.www" not in record_names

    def test_removes_managed_records(self, filter_instance):
        """Records managed by external-dns should be removed."""
        zone = MockZone(
            "example.com.",
            [
                MockRecord("extdns-a.www", "TXT", ["heritage=external-dns"]),
                MockRecord("www", "A", ["1.2.3.4"]),
                MockRecord("mail", "MX", ["10 mail.example.com."]),
            ],
        )

        result = filter_instance.process_target_zone(zone, None)

        record_names = [r.name for r in result.records]
        assert "www" not in record_names
        assert "mail" in record_names

    def test_matches_name_and_type(self, filter_instance):
        """Only matching (name, type) pairs should be removed."""
        zone = MockZone(
            "example.com.",
            [
                MockRecord(
                    "extdns-a.www", "TXT", ["heritage=external-dns"]
                ),  # Manages www A
                MockRecord("www", "A", ["1.2.3.4"]),  # Should be removed
                MockRecord("www", "MX", ["10 mail.example.com."]),  # Should remain
                MockRecord("www", "TXT", ["some-txt-value"]),  # Should remain
            ],
        )

        result = filter_instance.process_target_zone(zone, None)

        remaining = [(r.name, r._type) for r in result.records]
        assert ("www", "A") not in remaining
        assert ("www", "MX") in remaining
        assert ("www", "TXT") in remaining

    def test_preserves_unmanaged(self, filter_instance):
        """Records not managed by external-dns should remain."""
        zone = MockZone(
            "example.com.",
            [
                MockRecord("other", "A", ["1.2.3.4"]),
                MockRecord("mail", "MX", ["10 mail.example.com."]),
            ],
        )

        result = filter_instance.process_target_zone(zone, None)

        assert len(result.records) == 2

    def test_preserves_same_name_different_type(self, filter_instance):
        """MX at 'www' should remain when only A is managed."""
        zone = MockZone(
            "example.com.",
            [
                MockRecord("extdns-a.www", "TXT", ["heritage=external-dns"]),
                MockRecord("www", "A", ["1.2.3.4"]),
                MockRecord("www", "MX", ["10 mail.example.com."]),
            ],
        )

        result = filter_instance.process_target_zone(zone, None)

        remaining = [(r.name, r._type) for r in result.records]
        assert ("www", "MX") in remaining

    def test_handles_apex(self, filter_instance):
        """Apex records managed by external-dns should be removed."""
        zone = MockZone(
            "example.com.",
            [
                MockRecord("extdns-a", "TXT", ["heritage=external-dns"]),
                MockRecord("", "A", ["1.2.3.4"]),
                MockRecord("", "MX", ["10 mail.example.com."]),
            ],
        )

        result = filter_instance.process_target_zone(zone, None)

        remaining = [(r.name, r._type) for r in result.records]
        assert ("", "A") not in remaining
        assert ("", "MX") in remaining

    def test_returns_zone(self, filter_instance):
        """Should return the modified zone object."""
        zone = MockZone("example.com.")
        result = filter_instance.process_target_zone(zone, None)
        assert result is zone


class TestProcessSourceZone:
    """Tests for process_source_zone()."""

    @pytest.fixture
    def filter_instance(self):
        return ExternalDnsFilter("test")

    def test_removes_txt_markers(self, filter_instance):
        """External-dns TXT markers should be removed from source."""
        zone = MockZone(
            "example.com.",
            [
                MockRecord("extdns-a.www", "TXT", ["heritage=external-dns"]),
                MockRecord("www", "A", ["1.2.3.4"]),
            ],
        )

        result = filter_instance.process_source_zone(zone, [])

        record_names = [r.name for r in result.records]
        assert "extdns-a.www" not in record_names

    def test_removes_managed_records(self, filter_instance):
        """Records managed by external-dns should be removed from source."""
        zone = MockZone(
            "example.com.",
            [
                MockRecord("extdns-a.api", "TXT", ["heritage=external-dns"]),
                MockRecord("api", "A", ["5.6.7.8"]),
            ],
        )

        result = filter_instance.process_source_zone(zone, [])

        record_names = [r.name for r in result.records]
        assert "api" not in record_names

    def test_matches_name_and_type(self, filter_instance):
        """Only matching (name, type) pairs should be removed from source."""
        zone = MockZone(
            "example.com.",
            [
                MockRecord("extdns-cname.blog", "TXT", ["heritage=external-dns"]),
                MockRecord("blog", "CNAME", ["blog.external.com."]),
                MockRecord("blog", "TXT", ["verification-token"]),
            ],
        )

        result = filter_instance.process_source_zone(zone, [])

        remaining = [(r.name, r._type) for r in result.records]
        assert ("blog", "CNAME") not in remaining
        assert ("blog", "TXT") in remaining

    def test_preserves_unmanaged(self, filter_instance):
        """Records not managed by external-dns should remain in source."""
        zone = MockZone(
            "example.com.",
            [
                MockRecord("www", "A", ["1.2.3.4"]),
                MockRecord("mail", "MX", ["10 mail.example.com."]),
            ],
        )

        result = filter_instance.process_source_zone(zone, [])

        assert len(result.records) == 2

    def test_preserves_same_name_different_type(self, filter_instance):
        """TXT at 'api' should remain when only A is managed."""
        zone = MockZone(
            "example.com.",
            [
                MockRecord("extdns-a.api", "TXT", ["heritage=external-dns"]),
                MockRecord("api", "A", ["5.6.7.8"]),
                MockRecord("api", "TXT", ["verification"]),
            ],
        )

        result = filter_instance.process_source_zone(zone, [])

        remaining = [(r.name, r._type) for r in result.records]
        assert ("api", "TXT") in remaining

    def test_handles_apex(self, filter_instance):
        """Apex records managed by external-dns should be removed from source."""
        zone = MockZone(
            "example.com.",
            [
                MockRecord("extdns-a", "TXT", ["heritage=external-dns"]),
                MockRecord("", "A", ["1.2.3.4"]),
            ],
        )

        result = filter_instance.process_source_zone(zone, [])

        remaining = [(r.name, r._type) for r in result.records]
        assert ("", "A") not in remaining

    def test_returns_zone(self, filter_instance):
        """Should return the modified zone object."""
        zone = MockZone("example.com.")
        result = filter_instance.process_source_zone(zone, [])
        assert result is zone


class TestProcessSourceAndTargetZones:
    """Tests for process_source_and_target_zones()."""

    @pytest.fixture
    def filter_instance(self):
        return ExternalDnsFilter("test")

    def test_apex_double_definition_converges(self, filter_instance):
        """Apex A defined in BOTH the YAML source and owned by external-dns
        in live DNS should be removed from both zones (the real drift bug).

        The source/YAML has no TXT marker, so process_source_zone() alone
        leaves the apex A in desired while process_target_zone() strips it
        from existing -> octodns would plan a perpetual create. After the
        target pass populates the owned set, process_source_and_target_zones()
        must strip the apex A from desired too, leaving no change.
        """
        existing = MockZone(
            "example.com.",
            [
                MockRecord(
                    "extdns-a",
                    "TXT",
                    ["heritage=external-dns,external-dns/owner=default"],
                ),
                MockRecord("", "A", ["1.2.3.4"]),
                MockRecord("", "MX", ["10 mail.example.com."]),
            ],
        )
        # Desired (from YAML) has the same apex A but NO ownership marker.
        desired = MockZone(
            "example.com.",
            [
                MockRecord("", "A", ["1.2.3.4"]),
                MockRecord("", "MX", ["10 mail.example.com."]),
            ],
        )

        # Mirrors octodns provider.plan(): target pass first, then the
        # source-and-target pass.
        filter_instance.process_target_zone(existing, None)
        result_desired, result_existing = (
            filter_instance.process_source_and_target_zones(desired, existing, None)
        )

        desired_pairs = [(r.name, r._type) for r in result_desired.records]
        existing_pairs = [(r.name, r._type) for r in result_existing.records]

        # Apex A is gone from both -> no create/update/delete planned.
        assert ("", "A") not in desired_pairs
        assert ("", "A") not in existing_pairs
        # Non-managed apex records (MX) are preserved on both sides.
        assert ("", "MX") in desired_pairs
        assert ("", "MX") in existing_pairs

    def test_strips_managed_subdomain_from_desired(self, filter_instance):
        """A subdomain owned by external-dns is removed from desired."""
        existing = MockZone(
            "example.com.",
            [
                MockRecord("extdns-a.www", "TXT", ["heritage=external-dns"]),
                MockRecord("www", "A", ["1.2.3.4"]),
            ],
        )
        desired = MockZone(
            "example.com.",
            [
                MockRecord("www", "A", ["1.2.3.4"]),
                MockRecord("blog", "A", ["5.6.7.8"]),
            ],
        )

        filter_instance.process_target_zone(existing, None)
        result_desired, _ = filter_instance.process_source_and_target_zones(
            desired, existing, None
        )

        desired_pairs = [(r.name, r._type) for r in result_desired.records]
        assert ("www", "A") not in desired_pairs
        assert ("blog", "A") in desired_pairs

    def test_owner_id_mismatch_leaves_desired_untouched(self):
        """When the marker owner does not match the configured owner_id, the
        record is not treated as managed and desired is left alone."""
        f = ExternalDnsFilter("test", owner_id="my-cluster")
        existing = MockZone(
            "example.com.",
            [
                MockRecord(
                    "extdns-a",
                    "TXT",
                    ["heritage=external-dns,external-dns/owner=other-cluster"],
                ),
                MockRecord("", "A", ["1.2.3.4"]),
            ],
        )
        desired = MockZone("example.com.", [MockRecord("", "A", ["1.2.3.4"])])

        f.process_target_zone(existing, None)
        result_desired, _ = f.process_source_and_target_zones(
            desired, existing, None
        )

        desired_pairs = [(r.name, r._type) for r in result_desired.records]
        assert ("", "A") in desired_pairs

    def test_no_target_pass_leaves_desired_untouched(self, filter_instance):
        """Without a prior target pass the owned set is empty -> no-op."""
        desired = MockZone("example.com.", [MockRecord("", "A", ["1.2.3.4"])])
        result_desired, _ = filter_instance.process_source_and_target_zones(
            desired, MockZone("example.com."), None
        )
        assert ("", "A") in [(r.name, r._type) for r in result_desired.records]

    def test_returns_both_zones(self, filter_instance):
        """Should return the (desired, existing) tuple."""
        desired = MockZone("example.com.")
        existing = MockZone("example.com.")
        result = filter_instance.process_source_and_target_zones(
            desired, existing, None
        )
        assert result == (desired, existing)


class TestWildcardReplacement:
    """external-dns --txt-wildcard-replacement: the marker of *.apps is
    named after the replacement label, not after the asterisk."""

    @staticmethod
    def marker(name: str) -> MockRecord:
        return MockRecord(name, "TXT", ["heritage=external-dns"])

    @staticmethod
    def pairs(zone) -> set[tuple[str, str]]:
        return {(r.name, r._type) for r in zone.records}

    def zone(self, *records) -> MockZone:
        return MockZone("example.com.", list(records))

    @pytest.fixture
    def filter_instance(self):
        return ExternalDnsFilter("test", txt_wildcard_replacement="wildcard")

    @pytest.mark.parametrize(
        ("marker_name", "record_name"),
        [("extdns-a.wildcard.apps", "*.apps"), ("extdns-a.wildcard", "*")],
    )
    def test_wildcard_is_left_alone(self, filter_instance, marker_name, record_name):
        existing = self.zone(
            self.marker(marker_name),
            MockRecord(record_name, "A", ["1.2.3.4"]),
            MockRecord("keep", "A", ["5.6.7.8"]),
        )
        desired = self.zone(MockRecord(record_name, "A", ["1.2.3.4"]))

        filter_instance.process_target_zone(existing, None)
        filter_instance.process_source_and_target_zones(desired, existing, None)

        assert self.pairs(existing) == {("keep", "A")}
        assert self.pairs(desired) == set()

    def test_wildcard_in_source_zone(self, filter_instance):
        source = self.zone(
            self.marker("extdns-a.wildcard.apps"),
            MockRecord("*.apps", "A", ["1.2.3.4"]),
        )

        assert self.pairs(filter_instance.process_source_zone(source, None)) == set()

    def test_literal_name_is_left_alone_too(self, filter_instance):
        """external-dns gives wildcard.apps and *.apps one marker name."""
        existing = self.zone(
            self.marker("extdns-a.wildcard.apps"),
            MockRecord("wildcard.apps", "A", ["1.2.3.4"]),
        )

        filter_instance.process_target_zone(existing, None)

        assert self.pairs(existing) == set()

    def test_label_is_matched_without_case(self):
        """octoDNS lower-cases record names; the setting may not be."""
        existing = self.zone(
            self.marker("extdns-a.wildcard.apps"),
            MockRecord("*.apps", "A", ["1.2.3.4"]),
        )

        ExternalDnsFilter(
            "test", txt_wildcard_replacement="WildCard"
        ).process_target_zone(existing, None)

        assert self.pairs(existing) == set()

    def test_another_zone_planned_in_between(self, filter_instance):
        """octoDNS shares one processor between zones planned in parallel."""
        ours = self.zone(
            self.marker("extdns-a.wildcard.apps"),
            MockRecord("*.apps", "A", ["1.2.3.4"]),
        )
        theirs = MockZone(
            "example.org.",
            [
                self.marker("extdns-a.wildcard.web"),
                MockRecord("*.web", "A", ["5.6.7.8"]),
            ],
        )
        desired = self.zone(
            MockRecord("*.apps", "A", ["1.2.3.4"]),
            MockRecord("*.web", "A", ["9.9.9.9"]),
        )

        filter_instance.process_target_zone(ours, None)
        filter_instance.process_target_zone(theirs, None)
        filter_instance.process_source_and_target_zones(desired, ours, None)

        assert self.pairs(desired) == {("*.web", "A")}

    def test_label_elsewhere_is_not_mapped(self, filter_instance):
        existing = self.zone(
            self.marker("extdns-a.api.wildcard.apps"),
            MockRecord("*.apps", "A", ["1.2.3.4"]),
        )

        filter_instance.process_target_zone(existing, None)

        assert ("*.apps", "A") in self.pairs(existing)

    def test_unset_keeps_the_label_literal(self):
        existing = self.zone(
            self.marker("extdns-a.wildcard.apps"),
            MockRecord("wildcard.apps", "A", ["1.2.3.4"]),
            MockRecord("*.apps", "A", ["5.6.7.8"]),
        )

        ExternalDnsFilter("test").process_target_zone(existing, None)

        assert self.pairs(existing) == {("*.apps", "A")}
