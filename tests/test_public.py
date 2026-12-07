"""Public smoke tests for the TLS downgrade guard."""

from __future__ import annotations

import pytest

from tlsdown import (
    STAGES,
    VERSIONS,
    parse_server,
    profile,
    read_hello,
    run_hello,
    sentinel_expected,
    suite_ok,
    version_rank,
)


def server(max_version="1.3", min_version="1.2", groups=None, alpn=None,
           forward=True, resumption=True, ticket_age=10):
    return {
        "server": {
            "max_version": max_version,
            "min_version": min_version,
            "groups": list(["x25519", "secp256r1"] if groups is None else groups),
            "alpn": list(["h2", "http/1.1"] if alpn is None else alpn),
            "require_forward_secrecy": forward,
            "allow_resumption": resumption,
            "max_ticket_age": ticket_age,
        },
        "policy": {},
    }


def hello(version="1.3", suite="tls_aes_128_gcm_sha256", group="x25519", alpn="h2",
          sentinel="", resumed=False, ticket_version="", ticket_age=0):
    return {
        "version": version,
        "suite": suite,
        "group": group,
        "alpn": alpn,
        "sentinel": sentinel,
        "resumed": resumed,
        "ticket_version": ticket_version,
        "ticket_age": ticket_age,
    }


def test_server_document_bounds():
    prof = profile()
    assert prof["stages"] == list(STAGES)
    assert prof["versions"] == list(VERSIONS)
    assert prof["sentinel_12"] == "0b0b0b0b"
    state = parse_server(server())
    assert state["max_version"] == "1.3" and state["min_version"] == "1.2"
    assert state["groups"] == ["x25519", "secp256r1"]
    assert state["alpn"] == ["h2", "http/1.1"]
    assert state["max_ticket_age"] == 10 and state["require_forward_secrecy"] is True
    dead = run_hello(dict(server(), server=None), hello())
    assert dead["stage"] == "document" and dead["stages"] == ["document"]
    for broken in (
        dict(server(), server={"max_version": "1.4"}),
        server(min_version="1.3", max_version="1.2"),
        server(groups=[]),
        server(groups=["x25519", "x25519"]),
        server(groups=["x448"]),
        server(alpn=[]),
        server(alpn=["h2", "spdy"]),
        server(ticket_age=61),
        dict(server(), spare=1),
    ):
        with pytest.raises(ValueError):
            parse_server(broken)


def test_hello_shape():
    fields = read_hello(hello())
    assert fields["version"] == "1.3" and fields["suite"] == "tls_aes_128_gcm_sha256"
    assert fields["resumed"] is False and fields["sentinel"] == ""
    assert read_hello(hello(version="1.2", suite="ecdhe_rsa_aes128_gcm_sha256",
                            sentinel="0b0b0b0b"))["sentinel"] == "0b0b0b0b"
    dead = run_hello(server(), hello(suite="bad"))
    assert dead["stage"] == "hello" and dead["stages"] == list(STAGES[:2])
    for broken in (
        hello(version="1.1"),
        hello(suite="TLS_AES_128_GCM_SHA256"),
        hello(suite="_tls_aes"),
        hello(group="x448"),
        hello(alpn="spdy"),
        hello(sentinel="0c0c"),
        hello(resumed=True),
        hello(ticket_version="1.2"),
        hello(ticket_age=5),
        hello(resumed=True, ticket_version="1.3", ticket_age=61),
        dict(hello(), spare=1),
    ):
        with pytest.raises(ValueError):
            read_hello(broken)


def test_version_range_and_sentinel():
    state = parse_server(server())
    assert version_rank("1.2") == 0 and version_rank("1.3") == 1
    assert sentinel_expected(state, "1.2") == "0b0b0b0b"
    assert sentinel_expected(state, "1.3") == ""
    top = run_hello(server(), hello())
    assert top["state"] == "accepted" and top["version"] == "1.3"
    down = run_hello(server(), hello(version="1.2", suite="ecdhe_rsa_aes128_gcm_sha256"))
    assert down["state"] == "dropped" and down["stage"] == "version"
    assert down["reason"] == "downgrade_sentinel"
    good = run_hello(server(), hello(version="1.2", suite="ecdhe_rsa_aes128_gcm_sha256",
                                     sentinel="0b0b0b0b"))
    assert good["state"] == "accepted" and good["version"] == "1.2"
    only12 = parse_server(server(max_version="1.2"))
    assert sentinel_expected(only12, "1.2") == ""
    assert run_hello(server(max_version="1.2"),
                     hello(version="1.2", suite="ecdhe_rsa_aes128_gcm_sha256"))[
        "state"
    ] == "accepted"
    with pytest.raises(ValueError):
        version_rank("1.1")


def test_suite_group_and_alpn_policy():
    state = parse_server(server())
    assert suite_ok(state, hello()) is True
    assert suite_ok(state, hello(group="ffdhe2048")) is False
    assert suite_ok(state, hello(alpn="h3")) is False
    family = run_hello(server(), hello(suite="ecdhe_rsa_aes128_gcm_sha256"))
    assert family["state"] == "dropped" and family["stage"] == "suite"
    assert family["reason"] == "bad_suite"
    legacy = run_hello(server(), hello(version="1.2", suite="rsa_aes128_gcm_sha256",
                                       sentinel="0b0b0b0b"))
    assert legacy["reason"] == "not_forward_secret"
    group = run_hello(server(), hello(group="secp384r1"))
    assert group["reason"] == "bad_group"
    weak = run_hello(server(), hello(group="ffdhe2048"))
    assert weak["reason"] == "bad_group"
    alpn = run_hello(server(), hello(alpn="h3"))
    assert alpn["reason"] == "bad_alpn"
    relaxed = server(forward=False)
    assert suite_ok(parse_server(relaxed), hello(version="1.2",
                                                 suite="rsa_aes128_gcm_sha256",
                                                 sentinel="0b0b0b0b")) is True


def test_resumption_emit_and_rollback():
    accepted = run_hello(server(), hello(resumed=True, ticket_version="1.3", ticket_age=5))
    assert accepted["state"] == "accepted" and accepted["action"] == "resumed"
    assert accepted["ticket_age"] == 5 and accepted["stages"] == list(STAGES)
    assert accepted["suite"] == "tls_aes_128_gcm_sha256" and accepted["group"] == "x25519"
    assert accepted["alpn"] == "h2" and accepted["sentinel"] == ""
    down = run_hello(server(), hello(version="1.2", suite="ecdhe_rsa_aes128_gcm_sha256",
                                     sentinel="0b0b0b0b", resumed=True,
                                     ticket_version="1.3", ticket_age=1))
    assert down["state"] == "dropped" and down["stage"] == "emit"
    assert down["reason"] == "resumption_downgrade"
    old = run_hello(server(ticket_age=4), hello(resumed=True, ticket_version="1.3",
                                                ticket_age=5))
    assert old["reason"] == "ticket_expired"
    denied = run_hello(server(resumption=False), hello(resumed=True, ticket_version="1.3",
                                                        ticket_age=1))
    assert denied["reason"] == "resumption_denied"
    edge = run_hello(server(ticket_age=5), hello(resumed=True, ticket_version="1.3",
                                                 ticket_age=5))
    assert edge["state"] == "accepted"
    for key in ("version", "suite", "group", "alpn", "sentinel", "action"):
        assert down[key] == ""
    assert down["ticket_age"] == 0
    for broken, stage in (
        (dict(server(), server=None), "document"),
        (hello(version="1.1"), "hello"),
        (hello(version="1.2", suite="ecdhe_rsa_aes128_gcm_sha256"), "version"),
        (hello(alpn="h3"), "suite"),
        (hello(resumed=True, ticket_version="1.3", ticket_age=11), "emit"),
    ):
        bad = run_hello(broken, hello()) if stage == "document" else run_hello(server(), broken)
        assert bad["state"] == "dropped" and bad["stage"] == stage
        assert bad["stages"] == list(STAGES[: STAGES.index(stage) + 1])
