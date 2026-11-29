from dastlib.scenarios.network import assets as perimeter


def test_is_ip_or_cidr():
    assert perimeter.is_ip_or_cidr("10.0.0.1")
    assert perimeter.is_ip_or_cidr("10.0.0.0/24")
    assert perimeter.is_ip_or_cidr("2001:db8::1")
    assert not perimeter.is_ip_or_cidr("example.com")
    assert not perimeter.is_ip_or_cidr("")
    assert not perimeter.is_ip_or_cidr(None)


def test_normalize_host_strips_scheme_port_path_wildcard():
    assert perimeter.normalize_host("https://Foo.Example.com:8443/path?x=1") == "foo.example.com"
    assert perimeter.normalize_host("*.api.example.com") == "api.example.com"
    assert perimeter.normalize_host("https://*.api.example.com:8443/path") == "api.example.com"
    assert perimeter.normalize_host("user@host.example.com") == "host.example.com"
    assert perimeter.normalize_host("example.com.") == "example.com"
    assert perimeter.normalize_host("10.1.2.3") == "10.1.2.3"
    assert perimeter.normalize_host("10.1.2.0/24") == "10.1.2.0/24"
    assert perimeter.normalize_host("2001:db8::1") == "2001:db8::1"
    assert perimeter.normalize_host("https://10.1.2.3/path") == "10.1.2.3"
    assert perimeter.normalize_host("пример.рф") == "xn--e1afmkfd.xn--p1ai"
    assert perimeter.normalize_host("https://[2001:db8::1]:8443/path") == "2001:db8::1"


def test_normalize_host_rejects_values_that_cannot_name_a_network_asset():
    invalid = (
        "not a domain",
        "",
        "   ",
        "localhost",
        "https://example.com:not-a-port/path",
        "\ud800.example.com",
        f"{'a' * 64}.example.com",
        "-edge.example.com",
        "edge_.example.com",
        "edge.example.123",
        f"{'a' * 246}.example",
    )
    for value in invalid:
        assert perimeter.normalize_host(value) is None, value


def test_aggregate_domains_dedupes_and_sorts():
    result = perimeter.aggregate_domains(
        ["https://b.example.com/", "A.EXAMPLE.com"],
        ["a.example.com", "*.b.example.com", "bad entry"],
        None,
    )
    assert result == ["a.example.com", "b.example.com"]


def test_cluster_inventory_shapes_produce_the_same_normalized_asset_list():
    cases = (
        (["10.0.0.1", "node.example.com", "junk value"], ["10.0.0.1", "node.example.com"]),
        (
            {
                "nodes": [
                    {"host": "relay1.example.com", "port": 7001},
                    {"ip": "10.0.0.9"},
                    {"endpoint": "https://relay2.example.com:443/x"},
                ]
            },
            ["10.0.0.9", "relay1.example.com", "relay2.example.com"],
        ),
        ({"n1": {"address": "10.0.0.1"}, "n2": {"fqdn": "n2.example.com"}}, ["10.0.0.1", "n2.example.com"]),
    )
    for payload, expected in cases:
        assert perimeter.parse_cluster_nodes(payload) == expected, payload


def test_merge_assets_classifies_domains_and_ips():
    merged = perimeter.merge_assets(
        ["a.example.com", "https://b.example.com/"],
        ["10.0.0.1", "10.0.0.0/24"],
        ["a.example.com"],  # duplicate
    )
    assert merged["domains"] == ["a.example.com", "b.example.com"]
    assert merged["ips"] == ["10.0.0.0/24", "10.0.0.1"]
    assert merged["all"] == ["10.0.0.0/24", "10.0.0.1", "a.example.com", "b.example.com"]


def test_perimeter_config_reads_block():
    org = {"perimeter": {"route53_profile": "probe-prod", "cluster_endpoints": ["https://x/nodes"]}}
    assert perimeter.perimeter_config(org)["route53_profile"] == "probe-prod"
    assert perimeter.perimeter_config({}) == {}
    assert perimeter.perimeter_config({"perimeter": "nope"}) == {}


def test_network_floor_is_the_deterministic_asset_by_skill_product():
    rows = perimeter.network_floor_rows(["a.example.com", "10.0.0.1"], ["network-services", "default-credentials"])
    assert rows == [
        {"id": "NET-a-example-com-network-services", "skill": "network-services", "scope": "a.example.com"},
        {"id": "NET-a-example-com-default-credentials", "skill": "default-credentials", "scope": "a.example.com"},
        {"id": "NET-10-0-0-1-network-services", "skill": "network-services", "scope": "10.0.0.1"},
        {"id": "NET-10-0-0-1-default-credentials", "skill": "default-credentials", "scope": "10.0.0.1"},
    ]
    rows_first = perimeter.network_floor_rows(["a.example.com"], ["network-services"])
    rows_second = perimeter.network_floor_rows(["a.example.com"], ["network-services", "network-services"])
    assert rows_first == rows_second  # duplicate skill input doesn't duplicate the row
    assert len(rows_second) == 1
    assert perimeter.network_floor_rows([], ["network-services"]) == []
    assert perimeter.network_floor_rows(["a.example.com"], []) == []
    assert perimeter.network_floor_rows(None, None) == []
