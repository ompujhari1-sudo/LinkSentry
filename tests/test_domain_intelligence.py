
from unittest.mock import MagicMock, patch

import dns.resolver

from analyzer.domain_intelligence import get_dns_records


def test_invalid_empty_domain():
    result = get_dns_records("")
    assert "error" in result


def test_invalid_ip_address():
    result = get_dns_records("8.8.8.8")
    assert "error" in result


def test_invalid_domain_format():
    result = get_dns_records("localhost")
    assert "error" in result


@patch("analyzer.domain_intelligence.dns.resolver.Resolver")
def test_dns_records_success(mock_resolver):
    resolver = mock_resolver.return_value

    def mock_resolve(domain, record_type):
        if record_type == "A":
            return [MagicMock(to_text=lambda: "142.250.1.1")]
        if record_type == "NS":
            return [MagicMock(to_text=lambda: "ns1.example.com.")]
        raise dns.resolver.NoAnswer

    resolver.resolve.side_effect = mock_resolve

    result = get_dns_records("example.com")

    assert result["domain"] == "example.com"
    assert result["records"]["A"] == ["142.250.1.1"]
    assert result["records"]["NS"] == ["ns1.example.com."]
    assert result["records"]["MX"] == []


@patch("analyzer.domain_intelligence.dns.resolver.Resolver")
def test_dns_no_answer(mock_resolver):
    resolver = mock_resolver.return_value
    resolver.resolve.side_effect = dns.resolver.NXDOMAIN

    result = get_dns_records("example.com")

    assert result["records"]["A"] == []
    assert result["records"]["MX"] == []
