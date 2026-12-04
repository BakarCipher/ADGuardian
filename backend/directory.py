import os
import re
import ssl
from datetime import datetime, timezone
from threading import Event
from time import monotonic
from typing import Annotated, Literal

from ldap3 import BASE, DEREF_NEVER, NONE, SUBTREE, Connection, Server, Tls
from ldap3.core.exceptions import LDAPExceptionError, LDAPInvalidDnError
from ldap3.protocol.formatters.formatters import format_sid
from ldap3.utils.dn import parse_dn
from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

Text = Annotated[str, Field(min_length=1, max_length=1024)]
Kind = Literal["domain", "ou", "user", "service", "group", "computer", "controller"]
MAX_OBJECTS = 5000
DAY = 86400
DEFAULT_BASELINE = {
    "min_length": 14,
    "history": 24,
    "max_lockout_threshold": 10,
    "min_lockout_minutes": 15,
    "inactive_days": 90,
    "privileged_password_days": 365,
}
PROFILES = {
    "identity": {"identity"},
    "privilege": {"privilege"},
    "policy": {"policy", "controller"},
    "comprehensive": {"identity", "privilege", "policy", "controller"},
}


def dns_name(value):
    value = value.strip().lower()
    if (
        len(value) > 253
        or "." not in value
        or not all(
            re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label)
            for label in value.split(".")
        )
    ):
        raise ValueError("Enter a fully qualified DNS name")
    return value


def domain_dn(name):
    return ",".join("DC=" + label for label in name.split("."))


def dn_parts(value):
    try:
        parts = parse_dn(value, strip=True)
    except (LDAPInvalidDnError, ValueError, TypeError, AttributeError) as exc:
        raise ValueError("Invalid distinguished name") from exc
    if not parts or any(separator == "+" for _, _, separator in parts):
        raise ValueError("Use a single value per distinguished-name component")
    return tuple((key.lower(), val.casefold()) for key, val, _ in parts)


def within(dn, base):
    parts, scope = dn_parts(dn), dn_parts(base)
    return parts[-len(scope) :] == scope


class Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)


class Node(Strict):
    id: Text
    name: Annotated[str, Field(min_length=1, max_length=256)]
    kind: Kind
    username: Text | None = None
    sid: Annotated[str, Field(pattern=r"^S-1-(?:\d+-){1,14}\d+$", max_length=184)] | None = None
    enabled: bool | None = None
    security_group: bool | None = None
    password_never_expires: bool | None = None
    password_last_set: int | None = Field(None, ge=0, le=253402300799)
    last_logon: int | None = Field(None, ge=0, le=253402300799)
    expires: int | None = Field(None, ge=0, le=253402300799)
    os: Text | None = None
    os_version: Text | None = None
    patch: Text | None = None
    ldap_signing: bool | None = None
    smb_signing: bool | None = None
    audit: bool | None = None
    time_sync: bool | None = None
    event_collection: bool | None = None


class Edge(Strict):
    source: Text
    target: Text
    kind: Literal["contains", "member", "delegated", "trust"]
    evidence: Text


class Policy(Strict):
    name: Text = "Default domain policy"
    min_length: int | None = Field(None, ge=0, le=1024)
    complexity: bool | None = None
    history: int | None = Field(None, ge=0, le=1024)
    max_age_days: float | None = Field(None, ge=0, le=999999)
    min_age_days: float | None = Field(None, ge=0, le=999999)
    lockout_threshold: int | None = Field(None, ge=0, le=65535)
    lockout_minutes: float | None = Field(None, ge=0, le=99999999)
    applies_to: list[Text] = Field(default_factory=list, max_length=MAX_OBJECTS)


class Observation(Strict):
    kind: Literal["gpo", "trust", "delegation", "acl", "audit"]
    object: Text
    evidence: Text


class Snapshot(Strict):
    schema_version: Literal[1] = 1
    domain: str
    synthetic: bool = False
    nodes: list[Node] = Field(max_length=MAX_OBJECTS)
    edges: list[Edge] = Field(default_factory=list, max_length=20000)
    policies: list[Policy] = Field(default_factory=list, max_length=100)
    observations: list[Observation] = Field(default_factory=list, max_length=1000)
    limitations: list[Text] = Field(default_factory=list, max_length=40)
    membership_complete: bool = False

    _domain = field_validator("domain")(dns_name)

    @model_validator(mode="after")
    def relationships(self):
        kinds = {node.id: node.kind for node in self.nodes}
        if len(kinds) != len(self.nodes):
            raise ValueError("Duplicate object identifiers")
        unique = set()
        for edge in self.edges:
            if edge.source not in kinds or edge.target not in kinds:
                raise ValueError("Relationship references an absent object")
            key = (edge.source, edge.target, edge.kind)
            if key in unique:
                raise ValueError("Duplicate relationships")
            unique.add(key)
            if edge.kind == "member" and (
                kinds[edge.target] != "group"
                or kinds[edge.source] not in {"user", "service", "group", "computer", "controller"}
            ):
                raise ValueError("Membership must connect an account or group to a group")
        return self


class CollectionError(Exception):
    pass


class Cancelled(CollectionError):
    pass


def check_cancel(stop):
    if stop.is_set():
        raise Cancelled()


def timestamp(value):
    if isinstance(value, datetime):
        if value.year <= 1601 or value.year >= 9999:
            return None
        return int(value.replace(tzinfo=value.tzinfo or timezone.utc).timestamp())
    try:
        ticks = int(value)
    except (TypeError, ValueError):
        return None
    if 116444736000000000 < ticks < 2650467744000000000:
        return (ticks - 116444736000000000) // 10000000
    return None


def interval(value, seconds):
    if value is None:
        return None
    if hasattr(value, "total_seconds"):
        return abs(value.total_seconds()) / seconds
    ticks = int(value)
    return 0 if ticks == -(2**63) else abs(ticks) / 10000000 / seconds


def values(row, key):
    return next((value for name, value in row.items() if name.casefold() == key.casefold()), None)


def single(row, key):
    value = values(row, key)
    return (value[0] if value else None) if isinstance(value, list) else value


def many(row, key):
    value = values(row, key)
    return value if isinstance(value, list) else ([] if value is None else [value])


def policy_from_row(row, fine=False):
    prefix = "msDS-" if fine else ""

    def take(regular, fg):
        return single(row, prefix + (fg if fine else regular))

    props = take("pwdProperties", "PasswordComplexityEnabled")
    return Policy(
        name=single(row, "name") if fine else "Default domain policy",
        min_length=take("minPwdLength", "MinimumPasswordLength"),
        complexity=None
        if props is None
        else (props is True or str(props).upper() == "TRUE" if fine else bool(int(props) & 1)),
        history=take("pwdHistoryLength", "PasswordHistoryLength"),
        max_age_days=interval(take("maxPwdAge", "MaximumPasswordAge"), DAY),
        min_age_days=interval(take("minPwdAge", "MinimumPasswordAge"), DAY),
        lockout_threshold=take("lockoutThreshold", "LockoutThreshold"),
        lockout_minutes=interval(take("lockoutDuration", "LockoutDuration"), 60),
        applies_to=[],
    )


ACCOUNT_ATTRIBUTES = [
    "objectClass",
    "name",
    "displayName",
    "sAMAccountName",
    "objectSid",
    "userAccountControl",
    "pwdLastSet",
    "lastLogonTimestamp",
    "accountExpires",
    "servicePrincipalName",
    "member",
    "primaryGroupID",
    "groupType",
    "operatingSystem",
    "operatingSystemVersion",
    "gPLink",
    "gPOptions",
]
POLICY_ATTRIBUTES = [
    "minPwdLength",
    "pwdProperties",
    "pwdHistoryLength",
    "maxPwdAge",
    "minPwdAge",
    "lockoutThreshold",
    "lockoutDuration",
]
FINE_ATTRIBUTES = [
    "name",
    "msDS-MinimumPasswordLength",
    "msDS-PasswordComplexityEnabled",
    "msDS-PasswordHistoryLength",
    "msDS-MaximumPasswordAge",
    "msDS-MinimumPasswordAge",
    "msDS-LockoutThreshold",
    "msDS-LockoutDuration",
    "msDS-PSOAppliesTo",
]


def validate_scope(name, approved, requested):
    root = domain_dn(name)
    if not requested or not approved:
        raise ValueError("Select at least one approved organizational unit")
    if any(not within(ou, root) or dn_parts(ou)[0][0] != "ou" for ou in approved):
        raise ValueError("Approved scopes must be organizational units inside the domain")
    if any(dn_parts(ou) not in {dn_parts(base) for base in approved} for ou in requested):
        raise ValueError("Select only explicitly approved organizational units")
    if len({dn_parts(ou) for ou in requested}) != len(requested):
        raise ValueError("Duplicate scopes")


def validate_endpoint(host, port):
    approved = {
        item.strip().lower()
        for item in os.getenv("ADG_LDAPS_ENDPOINTS", "").split(",")
        if item.strip()
    }
    if f"{host}:{port}" not in approved:
        raise ValueError("Endpoint is absent from the deployment LDAPS allowlist")


def collect(domain, scope, password, profile, stop: Event):
    validate_scope(domain.name, domain.approved_ous, scope)
    validate_endpoint(domain.host, domain.port)
    check_cancel(stop)
    root = domain_dn(domain.name)
    deadline = monotonic() + min(domain.timeout * 4, 90)
    tls = Tls(
        validate=ssl.CERT_REQUIRED,
        version=ssl.PROTOCOL_TLS_CLIENT,
        ca_certs_file=os.getenv("ADG_LDAPS_CA_FILE") or None,
        valid_names=[domain.host],
        sni=domain.host,
    )
    server = Server(
        domain.host,
        port=domain.port,
        use_ssl=True,
        get_info=NONE,
        tls=tls,
        connect_timeout=domain.timeout,
    )
    connection = Connection(
        server,
        user=domain.bind_identity,
        password=password,
        auto_referrals=False,
        receive_timeout=domain.timeout,
        auto_range=False,
        check_names=False,
        raise_exceptions=False,
    )
    nodes = [Node(id=root, name=domain.name, kind="domain")]
    limitations = [
        "Membership is limited to selected OUs. Built-in groups in containers outside the scope may be absent.",
        "lastLogonTimestamp is replicated and approximate. Missing timestamps are unknown.",
        "Host-level patch, LDAP signing, SMB signing, event collection, audit and time settings are unobserved over LDAP.",
        "GPO links are metadata. Effective policy, effective ACLs and external trusts were not evaluated.",
    ]
    observations = []
    rows = {}
    policies = []
    missing_links = False

    def checkpoint():
        check_cancel(stop)
        if monotonic() > deadline:
            raise CollectionError("The directory collection deadline expired.")

    try:
        if not connection.bind():
            raise CollectionError(
                "LDAPS bind failed. Check the lab CA, hostname and collection identity."
            )
        for ou in scope:
            checkpoint()
            entries = connection.extend.standard.paged_search(
                ou,
                "(|(objectClass=organizationalUnit)(objectClass=user)(objectClass=group))",
                search_scope=SUBTREE,
                dereference_aliases=DEREF_NEVER,
                attributes=ACCOUNT_ATTRIBUTES,
                paged_size=250,
                time_limit=domain.timeout,
                generator=True,
            )
            for entry in entries:
                checkpoint()
                if entry["type"] != "searchResEntry":
                    missing_links = True
                    continue
                dn = entry["dn"]
                if not within(dn, ou):
                    raise CollectionError(
                        "The directory returned an object outside the approved scope."
                    )
                rows[dn_parts(dn)] = (dn, entry["attributes"])
                if len(rows) >= MAX_OBJECTS:
                    raise CollectionError("Object limit exceeded. Select a narrower scope.")
            if (connection.result or {}).get("result") != 0:
                raise CollectionError(
                    "An approved OU was unreadable or the directory query was incomplete."
                )
        if "policy" in PROFILES[profile]:
            checkpoint()
            if connection.search(
                root,
                "(objectClass=domainDNS)",
                BASE,
                attributes=POLICY_ATTRIBUTES,
                dereference_aliases=DEREF_NEVER,
                time_limit=domain.timeout,
            ):
                policies.extend(
                    policy_from_row(item["attributes"])
                    for item in connection.response
                    if item["type"] == "searchResEntry"
                )
            else:
                limitations.append("Default domain password policy was inaccessible.")
            checkpoint()
            fine_base = f"CN=Password Settings Container,CN=System,{root}"
            if connection.search(
                fine_base,
                "(objectClass=msDS-PasswordSettings)",
                SUBTREE,
                attributes=FINE_ATTRIBUTES,
                dereference_aliases=DEREF_NEVER,
                size_limit=99,
                time_limit=domain.timeout,
            ):
                for item in connection.response:
                    if item["type"] == "searchResEntry":
                        row = item["attributes"]
                        policy = policy_from_row(row, fine=True)
                        policy.applies_to = [
                            rows[dn_parts(target)][0]
                            for target in many(row, "msDS-PSOAppliesTo")
                            if dn_parts(target) in rows
                        ]
                        policies.append(policy)
            elif (connection.result or {}).get("result") not in (0, 32):
                limitations.append(
                    "Fine-grained password policies were inaccessible or exceeded the limit."
                )
    except (OSError, LDAPExceptionError) as exc:
        raise CollectionError(
            "LDAPS transport failed. Check connectivity and the configured lab CA."
        ) from exc
    finally:
        connection.unbind()

    by_sid = {}
    edges = {}
    for dn, row in rows.values():
        checkpoint()
        classes = {value.casefold() for value in many(row, "objectClass")}
        uac = single(row, "userAccountControl")
        flags = int(uac or 0)
        kind = (
            "ou"
            if "organizationalunit" in classes
            else "group"
            if "group" in classes
            else ("controller" if flags & 8192 else "computer")
            if "computer" in classes
            else "service"
            if many(row, "servicePrincipalName")
            else "user"
        )
        sid = single(row, "objectSid")
        group_type = single(row, "groupType")
        node = Node(
            id=dn,
            kind=kind,
            name=single(row, "displayName") or single(row, "name") or dn[:256],
            username=single(row, "sAMAccountName"),
            sid=format_sid(sid) if isinstance(sid, bytes) else sid,
            enabled=None if uac is None else not bool(flags & 2),
            security_group=None if group_type is None else bool(int(group_type) & 0x80000000),
            password_never_expires=None if uac is None else bool(flags & 65536),
            password_last_set=timestamp(single(row, "pwdLastSet")),
            last_logon=timestamp(single(row, "lastLogonTimestamp")),
            expires=timestamp(single(row, "accountExpires")),
            os=single(row, "operatingSystem"),
            os_version=single(row, "operatingSystemVersion"),
        )
        nodes.append(node)
        if node.sid:
            by_sid[node.sid] = node
        parts = dn_parts(dn)
        parent = rows[parts[1:]][0] if parts[1:] in rows else root
        if parent != root or parts[1:] == dn_parts(root):
            edges[(parent, dn, "contains")] = Edge(
                source=parent,
                target=dn,
                kind="contains",
                evidence="Direct distinguished-name parent",
            )
        gp = single(row, "gPLink")
        if gp and len(observations) < 1000:
            observations.append(Observation(kind="gpo", object=dn, evidence=str(gp)[:1024]))
    for node in nodes[1:]:
        checkpoint()
        row = rows[dn_parts(node.id)][1]
        if node.kind == "group":
            for member in many(row, "member"):
                entry = rows.get(dn_parts(member))
                if entry:
                    edges[(entry[0], node.id, "member")] = Edge(
                        source=entry[0],
                        target=node.id,
                        kind="member",
                        evidence="Group member attribute",
                    )
                else:
                    missing_links = True
            missing_links |= any(key.casefold().startswith("member;range=") for key in row)
        primary = single(row, "primaryGroupID")
        if primary and node.sid:
            group = by_sid.get(f"{node.sid.rsplit('-', 1)[0]}-{primary}")
            if group and group.kind == "group":
                edges[(node.id, group.id, "member")] = Edge(
                    source=node.id,
                    target=group.id,
                    kind="member",
                    evidence="primaryGroupID and group SID",
                )
    if missing_links:
        limitations.append(
            "Some group links or referrals were omitted due to scope or server range limits."
        )
    return Snapshot(
        domain=domain.name,
        nodes=nodes,
        edges=list(edges.values()),
        policies=policies,
        observations=observations,
        limitations=limitations,
    )
