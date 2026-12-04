import ssl
from threading import Event
from types import SimpleNamespace

import pytest
from ldap3 import DEREF_NEVER

from backend import directory
from backend.analysis import analyze, privilege_paths
from backend.directory import CollectionError, Edge, Node, Snapshot

ROOT = "DC=lab,DC=test"
OU = f"OU=Scope,{ROOT}"
USER = f"CN=Taylor,{OU}"
GROUP = f"CN=Project Admins,{OU}"
ADMIN = f"CN=Domain Admins,{OU}"
STAMP = 1770000000


def row(dn, classes, **attrs):
    return {"type": "searchResEntry", "dn": dn, "attributes": {"objectClass": classes, **attrs}}


def mock_directory(monkeypatch, *, bind=True, out_of_scope=False):
    config = {}

    class Connection:
        result = {"result": 0}

        def __init__(self, server, **options):
            config.update(server=server, options=options)
            self.extend = SimpleNamespace(standard=SimpleNamespace(paged_search=self.paged_search))

        def bind(self):
            return bind

        def unbind(self):
            config["unbound"] = True

        def paged_search(self, base, _filter, **options):
            assert base == OU
            assert options["dereference_aliases"] == DEREF_NEVER
            assert "unicodePwd" not in options["attributes"]
            yield row(OU, ["organizationalUnit"], name=["Scope"])
            user_dn = USER if not out_of_scope else f"CN=Taylor,OU=Excluded,{ROOT}"
            yield row(
                user_dn,
                ["user"],
                name=["Taylor"],
                userAccountControl=["512"],
                lastLogonTimestamp=[str(116444736000000000 + STAMP * 10000000)],
            )
            yield row(GROUP, ["group"], name=["Project Admins"], member=[USER])
            yield row(
                ADMIN,
                ["group"],
                name=["Domain Admins"],
                groupType=["-2147483646"],
                objectSid=[
                    b"\x01\x05\x00\x00\x00\x00\x00\x05\x15\x00\x00\x00\x01\x00\x00\x00\x02\x00\x00\x00\x03\x00\x00\x00\x00\x02\x00\x00"
                ],
                member=[GROUP],
            )
            yield row(
                f"CN=Controller,{OU}",
                ["user", "computer"],
                name=["Controller"],
                userAccountControl=["8192"],
                operatingSystem=["Windows Server"],
            )

        def search(self, base, _filter, _scope, **options):
            assert options["dereference_aliases"] == DEREF_NEVER
            if base == ROOT:
                self.response = [
                    row(
                        ROOT,
                        ["domainDNS"],
                        minPwdLength=["8"],
                        pwdProperties=["1"],
                        pwdHistoryLength=["6"],
                        maxPwdAge=["-864000000000"],
                    )
                ]
                return True
            assert base == f"CN=Password Settings Container,CN=System,{ROOT}"
            self.result = {"result": 50}
            return False

    monkeypatch.setenv("ADG_LDAPS_ENDPOINTS", "dc.lab.test:636")
    monkeypatch.setattr(directory, "Connection", Connection)
    return config, SimpleNamespace(
        name="lab.test",
        approved_ous=[OU],
        host="dc.lab.test",
        port=636,
        bind_identity="read@lab.test",
        timeout=5,
    )


def test_ldaps_inventory_policy_and_privilege(monkeypatch):
    config, domain = mock_directory(monkeypatch)
    result = directory.collect(domain, [OU], "private", "comprehensive", Event())
    assert config["unbound"]
    assert config["server"].ssl and config["server"].tls.validate == ssl.CERT_REQUIRED
    assert config["server"].tls.valid_names == ["dc.lab.test"]
    assert config["options"]["auto_referrals"] is False
    assert result.policies[0].max_age_days == 1
    assert result.policies[0].complexity is True
    assert any("Fine-grained" in item for item in result.limitations)
    assert {node.id: node for node in result.nodes}[USER].last_logon == STAMP
    assert {node.id: node for node in result.nodes}[ADMIN].sid == "S-1-5-21-1-2-3-512"
    assert privilege_paths(result)[USER] == [[USER, GROUP, ADMIN]]
    findings, risk = analyze(result, "comprehensive", STAMP + 100 * 86400)
    assert any(f["title"] == "Inactive enabled account" for f in findings)
    assert risk["coverage_detail"]["controller"]["observed"] == 0
    assert not any(f["category"] == "controller" for f in findings)


@pytest.mark.parametrize(
    "options,message",
    [
        ({"bind": False}, "bind failed"),
        ({"out_of_scope": True}, "outside the approved scope"),
    ],
)
def test_ldaps_rejects_failed_bind_and_out_of_scope_rows(monkeypatch, options, message):
    config, domain = mock_directory(monkeypatch, **options)
    with pytest.raises(CollectionError, match=message):
        directory.collect(domain, [OU], "private", "identity", Event())
    assert config["unbound"]


def test_dn_validation_and_cyclic_group_paths():
    with pytest.raises(ValueError):
        directory.validate_scope("lab.test", ["OU=bad,broken"], ["OU=bad,broken"])
    snapshot = Snapshot(
        domain="lab.test",
        nodes=[
            Node(id="u", name="User", kind="user"),
            Node(id="x", name="Nested", kind="group"),
            Node(id="a", name="Admin", kind="group", sid="S-1-5-21-1-2-3-512"),
        ],
        edges=[
            Edge(source=a, target=b, kind="member", evidence="fixture")
            for a, b in [("u", "x"), ("x", "a"), ("a", "x")]
        ],
    )
    assert privilege_paths(snapshot)["u"] == [["u", "x", "a"]]
