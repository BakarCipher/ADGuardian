from collections import defaultdict, deque
from hashlib import sha256

from .directory import DAY, DEFAULT_BASELINE, PROFILES, Edge, Node, Policy, Snapshot

SEVERITIES = {"Informational": 0, "Low": 2, "Medium": 5, "High": 12, "Critical": 25}
WELL_KNOWN = {
    "S-1-5-32-544": "Administrators",
    "S-1-5-32-548": "Account Operators",
    "S-1-5-32-549": "Server Operators",
    "S-1-5-32-550": "Print Operators",
    "S-1-5-32-551": "Backup Operators",
}
DOMAIN_RIDS = {"512": "Domain Admins", "518": "Schema Admins", "519": "Enterprise Admins"}


def privileged_group(node):
    if node.kind != "group" or not node.sid or node.security_group is False:
        return None
    if node.sid.startswith("S-1-5-21-") and len(node.sid.split("-")) == 8:
        return DOMAIN_RIDS.get(node.sid.rsplit("-", 1)[-1])
    return WELL_KNOWN.get(node.sid)


def privilege_paths(snapshot):
    parents = defaultdict(set)
    for edge in snapshot.edges:
        if edge.kind == "member":
            parents[edge.target].add(edge.source)
    evidence = defaultdict(list)
    for group in snapshot.nodes:
        if not privileged_group(group):
            continue
        next_node = {group.id: None}
        pending = deque([group.id])
        while pending:
            target = pending.popleft()
            for member in sorted(parents[target]):
                if member in next_node:
                    continue
                next_node[member] = target
                pending.append(member)
                path = [member]
                current = target
                while current is not None and len(path) < 32:
                    path.append(current)
                    current = next_node[current]
                if current is None and len(evidence[member]) < 5:
                    evidence[member].append(path)
    return evidence


def analyze(snapshot, profile, at, baseline=None):
    thresholds = DEFAULT_BASELINE | (baseline or {})
    enabled = PROFILES[profile]
    paths = privilege_paths(snapshot)
    findings = []
    checks = defaultdict(lambda: [0, 0])

    def observed(category, value):
        checks[category][1] += 1
        checks[category][0] += value is not None
        return value is not None

    def add(
        rule, obj, title, category, severity, evidence, explanation, remediation, confidence="High"
    ):
        findings.append(
            {
                "key": sha256(f"{rule}\0{obj.casefold()}".encode()).hexdigest(),
                "object_id": obj,
                "title": title,
                "category": category,
                "severity": severity,
                "confidence": confidence,
                "evidence": evidence,
                "explanation": explanation,
                "remediation": remediation,
            }
        )

    for node in snapshot.nodes:
        if node.kind in {"user", "service"}:
            path = paths.get(node.id)
            if "identity" in enabled:
                if (
                    observed("identity", node.enabled)
                    and node.enabled
                    and observed("identity", node.last_logon)
                ):
                    age = (at - node.last_logon) // DAY
                    if age >= thresholds["inactive_days"]:
                        title = (
                            "Potentially stale service account"
                            if node.kind == "service"
                            else "Inactive enabled account"
                        )
                        add(
                            "inactive",
                            node.id,
                            title,
                            "identity",
                            "Medium",
                            {
                                "last_logon_days": age,
                                "enabled": True,
                                "threshold_days": thresholds["inactive_days"],
                            },
                            "The available logon timestamp indicates extended inactivity.",
                            "Confirm business ownership and recent activity before disabling the account.",
                            "Medium",
                        )
                if (
                    observed("identity", node.password_never_expires)
                    and node.password_never_expires
                ):
                    add(
                        "noexpiry",
                        node.id,
                        "Password configured to never expire",
                        "identity",
                        "High" if path else "Low",
                        {
                            "password_never_expires": True,
                            "privilege_path": path[0] if path else None,
                        },
                        "An indefinite password lifetime may conflict with the account's rotation controls.",
                        "Confirm managed rotation and migrate compatible services to managed identities.",
                    )
                if path and observed("identity", node.password_last_set):
                    age = (at - node.password_last_set) // DAY
                    if age >= thresholds["privileged_password_days"]:
                        add(
                            "oldpwd",
                            node.id,
                            "Aged privileged password",
                            "identity",
                            "High",
                            {"password_age_days": age, "membership_path": path[0]},
                            "An observed privileged membership increases the impact of credential exposure.",
                            "Review rotation controls and migrate to a managed privileged identity.",
                        )
            if "privilege" in enabled and path:
                observed("privilege", node.enabled)
                if node.enabled is False or node.kind == "service" or len(path[0]) > 2:
                    title = (
                        "Disabled account retains privileged membership"
                        if node.enabled is False
                        else "Service account has privileged membership"
                        if node.kind == "service"
                        else "Nested privileged membership"
                    )
                    add(
                        "privileged-review",
                        node.id,
                        title,
                        "privilege",
                        "High" if node.kind == "service" or node.enabled is False else "Medium",
                        {"enabled": node.enabled, "membership_path": path[0]},
                        "The group link reaches an administrative group identified by its SID.",
                        "Confirm the assignment and remove unnecessary privilege through change control.",
                    )
        if node.kind == "controller" and "controller" in enabled:
            for field, label, severity in (
                ("ldap_signing", "LDAP signing", "High"),
                ("smb_signing", "SMB signing", "High"),
                ("audit", "Audit policy", "Medium"),
                ("time_sync", "Time synchronization", "Medium"),
                ("event_collection", "Security event collection", "Medium"),
            ):
                value = getattr(node, field)
                observed("controller", value)
                if value is False:
                    add(
                        field,
                        node.id,
                        f"{label} requires review",
                        "controller",
                        severity,
                        {field: False},
                        "The supplied observation records this control as disabled.",
                        "Confirm host settings and apply the approved controller baseline.",
                    )
    if "privilege" in enabled:
        observed("privilege", True if snapshot.membership_complete else None)
        for edge in snapshot.edges:
            if edge.kind == "delegated":
                add(
                    "delegation:" + edge.target,
                    edge.source,
                    "Observed delegated permission",
                    "privilege",
                    "Informational",
                    {"target": edge.target, "observation": edge.evidence},
                    "An explicit delegation was recorded. Effective access requires broader ACL evidence.",
                    "Confirm the delegation against the approved owner and purpose.",
                    "Medium",
                )
    if "policy" in enabled:
        for observation in snapshot.observations:
            if observation.kind in {"acl", "delegation", "trust", "audit"}:
                add(
                    "configuration:" + observation.kind + ":" + observation.evidence,
                    observation.object,
                    f"Observed {observation.kind} configuration",
                    "policy",
                    "Informational",
                    {"observation": observation.evidence},
                    "The snapshot provides a configuration observation for review.",
                    "Confirm scope, applicability and any compensating controls with the owner.",
                    "Medium",
                )
        if not snapshot.policies:
            observed("policy", None)
        for policy in snapshot.policies:
            for field, bad, target in (
                ("min_length", lambda v: v < thresholds["min_length"], thresholds["min_length"]),
                ("history", lambda v: v < thresholds["history"], thresholds["history"]),
                ("complexity", lambda v: not v, True),
                (
                    "lockout_threshold",
                    lambda v: not 0 < v <= thresholds["max_lockout_threshold"],
                    thresholds["max_lockout_threshold"],
                ),
                (
                    "lockout_minutes",
                    lambda v: v != 0 and v < thresholds["min_lockout_minutes"],
                    thresholds["min_lockout_minutes"],
                ),
            ):
                value = getattr(policy, field)
                if observed("policy", value) and bad(value):
                    add(
                        field,
                        policy.name,
                        f"Password policy · {field.replace('_', ' ')}",
                        "policy",
                        "Medium",
                        {"observed": value, "baseline": target},
                        "The observed setting deviates from the assessment baseline.",
                        "Review approved compensating controls and align settings through change control.",
                    )
    for area in enabled:
        if area not in checks:
            observed(area, None)
    penalty = sum(
        SEVERITIES[f["severity"]] * (1 if f["confidence"] == "High" else 0.65) for f in findings
    )
    known = sum(pair[0] for pair in checks.values())
    total = sum(pair[1] for pair in checks.values())
    return findings, {
        "score": round(max(0, 100 - penalty)) if known else None,
        "coverage": round(100 * known / total) if total else 0,
        "coverage_detail": {
            key: {"observed": pair[0], "attempted": pair[1]} for key, pair in sorted(checks.items())
        },
        "privileged": sorted(paths.keys()),
        "privileged_accounts": sum(
            node.kind in {"user", "service"} and node.id in paths for node in snapshot.nodes
        ),
        "baseline": thresholds,
        "methodology": "100 minus severity weights (2/5/12/25), scaled by 0.65 for medium confidence. "
        "Coverage counts observed checks within the selected profile. "
        "Missing evidence does not reduce the score. This is a triage indicator.",
    }


def demo_snapshot(at):
    ids = (
        "demo.test",
        "dc01",
        "ops",
        "people",
        "eng",
        "admin",
        "build",
        "mia",
        "jun",
        "pc02",
        "backup",
    )
    domain, dc, ops, people, eng, admin, build, mia, jun, pc, backup = ids
    sid = "S-1-5-21-100-200-300-"
    nodes = [
        Node(id=domain, name=domain, kind="domain"),
        Node(
            id=dc,
            name="DC-01",
            kind="controller",
            os="Windows Server (synthetic)",
            ldap_signing=True,
            smb_signing=False,
            audit=True,
        ),
        Node(id=ops, name="Operations", kind="ou"),
        Node(id=people, name="People", kind="ou"),
        Node(id=eng, name="Engineering", kind="group", sid=sid + "1101", security_group=True),
        Node(id=admin, name="Domain Admins", kind="group", sid=sid + "512", security_group=True),
        Node(
            id=build,
            name="Build Agent",
            username="svc-build",
            kind="service",
            enabled=True,
            last_logon=at - 125 * DAY,
            password_last_set=at - 400 * DAY,
            password_never_expires=True,
        ),
        Node(
            id=mia,
            name="Mia Chen",
            username="mia",
            kind="user",
            enabled=True,
            last_logon=at - DAY,
            password_never_expires=False,
        ),
        Node(
            id=jun,
            name="Jun Patel",
            username="jun",
            kind="user",
            enabled=False,
            password_last_set=at - 200 * DAY,
            password_never_expires=False,
        ),
        Node(id=pc, name="ENG-PC-02", kind="computer", os="Windows 11 (synthetic)"),
        Node(
            id=backup,
            name="Backup Operators",
            kind="group",
            sid="S-1-5-32-551",
            security_group=True,
        ),
    ]
    edges = [
        Edge(source=a, target=b, kind=kind, evidence="Synthetic fixture relationship")
        for kind, pairs in (
            (
                "contains",
                [
                    (domain, dc),
                    (domain, ops),
                    (domain, people),
                    (ops, eng),
                    (ops, admin),
                    (ops, backup),
                    (ops, build),
                    (ops, pc),
                    (people, mia),
                    (people, jun),
                ],
            ),
            ("member", [(build, eng), (eng, admin), (jun, backup), (mia, eng)]),
        )
        for a, b in pairs
    ]
    return Snapshot(
        domain=domain,
        synthetic=True,
        nodes=nodes,
        edges=edges,
        membership_complete=True,
        policies=[
            Policy(
                min_length=10,
                complexity=True,
                history=12,
                max_age_days=90,
                min_age_days=1,
                lockout_threshold=0,
                lockout_minutes=15,
            ),
        ],
        limitations=["Synthetic fixture. All identities and observations are illustrative."],
    )
