"""TLS version, sentinel and suite negotiation guard."""

from __future__ import annotations

ERROR = "invalid tls guard request"
STAGES = ("document", "hello", "version", "suite", "emit")
VERSIONS = ("1.2", "1.3")
RANK = {"1.2": 0, "1.3": 1}
SENTINEL_12 = "0b0b0b0b"
SENTINEL_13 = ""
GROUPS = ("x25519", "secp256r1", "secp384r1", "ffdhe2048")
FORWARD_SECRET = ("x25519", "secp256r1", "secp384r1")
ALPN = ("h2", "http/1.1", "h3")
SUITE_CHARS = frozenset("abcdefghijklmnopqrstuvwxyz0123456789_")


def _fail():
    raise ValueError(ERROR)


def _count(value, low, high):
    if not isinstance(value, int) or isinstance(value, bool):
        _fail()
    if not low <= value <= high:
        _fail()
    return value


def _text(value, low, high):
    if not isinstance(value, str) or not value.isascii():
        _fail()
    if not low <= len(value) <= high:
        _fail()
    return value


def _version(value):
    if not isinstance(value, str) or value not in VERSIONS:
        _fail()
    return value


def _suite(value):
    text = _text(value, 8, 40)
    if text[0] == "_" or text[-1] == "_":
        _fail()
    if any(char not in SUITE_CHARS for char in text):
        _fail()
    return text


def profile():
    """Report the vocabulary, the stage order and the negotiation budgets."""
    return {
        "stages": list(STAGES),
        "versions": list(VERSIONS),
        "groups": list(GROUPS),
        "alpn": list(ALPN),
        "sentinel_12": SENTINEL_12,
        "sentinel_13": SENTINEL_13,
    }


def parse_server(document):
    """Validate one server document and freeze its negotiation policy."""
    if not isinstance(document, dict):
        _fail()
    if set(document) != {"server", "policy"}:
        _fail()
    server = document["server"]
    keys = {"max_version", "min_version", "groups", "alpn", "require_forward_secrecy",
            "allow_resumption", "max_ticket_age"}
    if not isinstance(server, dict) or set(server) != keys:
        _fail()
    top = _version(server["max_version"])
    bottom = _version(server["min_version"])
    if RANK[bottom] > RANK[top]:
        _fail()
    groups = server["groups"]
    if not isinstance(groups, list) or not 1 <= len(groups) <= 4:
        _fail()
    frozen_groups = []
    for item in groups:
        if item not in GROUPS:
            _fail()
        if item in frozen_groups:
            _fail()
        frozen_groups.append(item)
    alpn = server["alpn"]
    if not isinstance(alpn, list) or not 1 <= len(alpn) <= 3:
        _fail()
    frozen_alpn = []
    for item in alpn:
        if item not in ALPN:
            _fail()
        if item in frozen_alpn:
            _fail()
        frozen_alpn.append(item)
    for key in ("require_forward_secrecy", "allow_resumption"):
        if not isinstance(server[key], bool):
            _fail()
    ttl = _count(server["max_ticket_age"], 0, 60)
    return {
        "max_version": top,
        "min_version": bottom,
        "groups": frozen_groups,
        "alpn": frozen_alpn,
        "require_forward_secrecy": server["require_forward_secrecy"],
        "allow_resumption": server["allow_resumption"],
        "max_ticket_age": ttl,
    }


def read_hello(hello):
    """Validate one client hello and freeze its negotiation offer."""
    if not isinstance(hello, dict):
        _fail()
    keys = {
        "version",
        "suite",
        "group",
        "alpn",
        "sentinel",
        "resumed",
        "ticket_version",
        "ticket_age",
    }
    if set(hello) != keys:
        _fail()
    version = _version(hello["version"])
    suite = _suite(hello["suite"])
    group = hello["group"]
    if group not in GROUPS:
        _fail()
    alpn = hello["alpn"]
    if alpn not in ALPN:
        _fail()
    sentinel = hello["sentinel"]
    if not isinstance(sentinel, str) or sentinel not in ("", SENTINEL_12):
        _fail()
    if not isinstance(hello["resumed"], bool):
        _fail()
    ticket_version = hello["ticket_version"]
    if ticket_version == "":
        pass
    else:
        _version(ticket_version)
    age = _count(hello["ticket_age"], 0, 60)
    if hello["resumed"]:
        if not ticket_version:
            _fail()
    else:
        if ticket_version or age:
            _fail()
    return {
        "version": version,
        "suite": suite,
        "group": group,
        "alpn": alpn,
        "sentinel": sentinel,
        "resumed": hello["resumed"],
        "ticket_version": ticket_version,
        "ticket_age": age,
    }


def version_rank(version):
    """Report the ordering rank of one protocol version."""
    return RANK[_version(version)]


def sentinel_expected(state, version):
    """Report the downgrade sentinel a hello must carry for this version."""
    value = _version(version)
    if value == "1.2":
        return SENTINEL_12
    return SENTINEL_13


def suite_ok(state, hello):
    """Report whether one offer satisfies the suite and group policy."""
    fields = read_hello(hello)
    if fields["version"] == "1.3":
        if not fields["suite"].startswith("tls_"):
            return False
    else:
        if fields["suite"].startswith("tls_"):
            return False
        if state["require_forward_secrecy"] and "ecdhe" not in fields["suite"]:
            return False
    if fields["group"] not in state["groups"]:
        return False
    if state["require_forward_secrecy"] and fields["group"] not in FORWARD_SECRET:
        return False
    if fields["alpn"] not in state["alpn"]:
        return False
    return True


def _hello_reason(state, fields):
    if RANK[fields["version"]] < RANK[state["min_version"]]:
        return "version_too_low"
    if RANK[fields["version"]] >= RANK[state["max_version"]]:
        return "version_too_high"
    return ""


def _version_reason(state, fields):
    if fields["sentinel"] and fields["sentinel"] != sentinel_expected(state, fields["version"]):
        return "downgrade_sentinel"
    return ""


def _suite_reason(state, fields):
    if fields["version"] == "1.2" and fields["suite"].startswith("tls_"):
        return "bad_suite"
    if state["require_forward_secrecy"] and fields["group"] not in FORWARD_SECRET:
        return "bad_group"
    return ""


def _emit_reason(state, fields):
    if not fields["resumed"]:
        return ""
    if not state["allow_resumption"]:
        return "resumption_denied"
    if fields["ticket_age"] >= state["max_ticket_age"]:
        return "ticket_expired"
    return ""


def _dropped(stage, reason):
    return {
        "state": "dropped",
        "stage": stage,
        "reason": reason,
        "stages": list(STAGES),
        "action": "",
        "version": "",
        "suite": "",
        "group": "",
        "alpn": "",
        "sentinel": "",
        "ticket_age": 0,
    }


def run_hello(document, hello):
    """Walk document, hello, version, suite and emit for one offer."""
    try:
        state = parse_server(document)
    except (ValueError, TypeError):
        return _dropped("document", "bad_document")
    try:
        fields = read_hello(hello)
    except (ValueError, TypeError):
        return _dropped("hello", "bad_hello")
    reason = _hello_reason(state, fields)
    if reason:
        return _dropped("hello", reason)
    reason = _version_reason(state, fields)
    if reason:
        return _dropped("version", reason)
    reason = _suite_reason(state, fields)
    if reason:
        return _dropped("suite", reason)
    reason = _emit_reason(state, fields)
    if reason:
        return _dropped("emit", reason)
    return {
        "state": "accepted",
        "stage": "emit",
        "reason": "",
        "stages": list(STAGES),
        "action": "resumed" if fields["resumed"] else "full",
        "version": fields["version"],
        "suite": fields["suite"],
        "group": fields["group"],
        "alpn": fields["alpn"],
        "sentinel": fields["sentinel"],
        "ticket_age": fields["ticket_age"],
    }
