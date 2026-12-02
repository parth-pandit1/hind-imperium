"""Tests for indicator refanging, classification, private blocking, and SSRF safety."""

import socket

import pytest

from app.services.analysis.classifier import (
    IndicatorValidationError,
    PrivateIndicatorError,
    classify_indicator,
)


def test_classify_hashes():
    sha = classify_indicator("  275A021BBFB6489E54D471899F7DB9D1663FC695EC2FE2A2C4538AABF651FD0F ")
    assert sha.indicator_type == "hash"
    assert sha.subtype == "sha256"
    assert sha.cleaned == sha.cleaned.lower()

    md5 = classify_indicator("44d88612fea8a8f36de82e1278abb02f")
    assert md5.indicator_type == "hash"
    assert md5.subtype == "md5"

    sha1 = classify_indicator("3395856ce81f2b7382dee72602f798b642f14140")
    assert sha1.indicator_type == "hash"
    assert sha1.subtype == "sha1"


def test_refang_defanged_inputs():
    url_res = classify_indicator("hxxps[:]//evil-c2[.]example[.]com/stage1(.)exe?a=1")
    assert url_res.indicator_type == "url"
    assert url_res.was_cleaned is True
    assert url_res.cleaned == "https://evil-c2.example.com/stage1.exe?a=1"

    dom_res = classify_indicator("malware(.)ru")
    assert dom_res.indicator_type == "domain"
    assert dom_res.was_cleaned is True
    assert dom_res.cleaned == "malware.ru"

    ip_res = classify_indicator("194[.]26[.]29[.]112")
    assert ip_res.indicator_type == "ip"
    assert ip_res.was_cleaned is True
    assert ip_res.cleaned == "194.26.29.112"


def test_classify_ipv4_ipv6_and_punycode():
    ipv4 = classify_indicator("8.8.8.8")
    assert ipv4.indicator_type == "ip"
    assert ipv4.subtype == "ipv4"

    ipv6 = classify_indicator("2001:4860:4860::8888")
    assert ipv6.indicator_type == "ip"
    assert ipv6.subtype == "ipv6"

    puny = classify_indicator("пример.рф")
    assert puny.indicator_type == "domain"
    assert puny.cleaned == "xn--e1afmkfd.xn--p1ai"

    ascii_puny = classify_indicator("xn--bcher-kva.example")
    assert ascii_puny.indicator_type == "domain"


@pytest.mark.parametrize(
    "target",
    [
        "127.0.0.1",
        "10.0.0.1",
        "172.16.5.4",
        "192.168.1.50",
        "169.254.169.254",
        "100.64.0.1",
        "::1",
        "fe80::1",
        "fd12:3456:789a::1",
        "localhost",
        "intranet.local",
        "http://169.254.169.254/latest/meta-data/",
        "http://localhost:8000/admin",
    ],
)
def test_private_and_reserved_addresses_blocked(target: str):
    with pytest.raises(PrivateIndicatorError):
        classify_indicator(target)


@pytest.mark.parametrize(
    "bad_input",
    [
        "",
        "   ",
        "a" * 2049,
        "ftp://example.com/file",
        "not_a_domain",
        "payload.exe",
        "123456",
        "http://invalid host/test",
    ],
)
def test_invalid_inputs_rejected(bad_input: str):
    with pytest.raises(IndicatorValidationError):
        classify_indicator(bad_input)


def test_classifier_makes_zero_outbound_or_dns_calls(monkeypatch):
    def fail_dns(*args, **kwargs):
        raise AssertionError(f"Unexpected DNS lookup: {args}")

    def fail_connect(*args, **kwargs):
        raise AssertionError(f"Unexpected socket connection: {args}")

    monkeypatch.setattr(socket, "getaddrinfo", fail_dns)
    monkeypatch.setattr(socket, "gethostbyname", fail_dns)
    monkeypatch.setattr(socket, "create_connection", fail_connect)

    assert classify_indicator("https://example.com/test").indicator_type == "url"
    assert classify_indicator("8.8.8.8").indicator_type == "ip"
    assert classify_indicator("example.org").indicator_type == "domain"


def test_expected_type_validation():
    assert classify_indicator("8.8.8.8", expected_type="ip").indicator_type == "ip"
    assert classify_indicator("example.com", expected_type="domain").indicator_type == "domain"
    assert (
        classify_indicator("https://example.com/", expected_type="url").indicator_type == "url"
    )
    hash_res = classify_indicator("44d88612fea8a8f36de82e1278abb02f", expected_type="hash")
    assert hash_res.subtype == "md5"

    with pytest.raises(IndicatorValidationError, match="Switch to the DOMAIN section"):
        classify_indicator("example.com", expected_type="ip")

    with pytest.raises(IndicatorValidationError, match="Switch to the IP section"):
        classify_indicator("8.8.8.8", expected_type="domain")

    with pytest.raises(IndicatorValidationError, match="Invalid hash input"):
        classify_indicator("not_a_hash", expected_type="hash")

    with pytest.raises(PrivateIndicatorError):
        classify_indicator("127.0.0.1", expected_type="ip")
