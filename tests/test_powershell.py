import os
import shutil
import subprocess
from pathlib import Path

import pytest

from backend.analysis import privilege_paths
from backend.directory import Snapshot

FIXTURE = r"""
function Get-ADObject {
    param($Server, $SearchBase, $SearchScope, $LDAPFilter, $Properties, $ResultPageSize, $ResultSetSize)
    if ($Server -ne 'dc01.lab.test' -or $SearchBase -ne 'OU=Approved,DC=lab,DC=test') {
        throw 'Unexpected scope or endpoint'
    }
    [pscustomobject]@{ObjectClass='organizationalUnit'; DistinguishedName=$SearchBase}
    [pscustomobject]@{
        ObjectClass='user'; DistinguishedName="CN=Lab Person,$SearchBase"
        objectSid='S-1-5-21-100-200-300-1100'; userAccountControl=512
        pwdLastSet=133800000000000000
    }
    [pscustomobject]@{
        ObjectClass='group'; DistinguishedName="CN=Domain Admins,$SearchBase"
        objectSid='S-1-5-21-100-200-300-512'; groupType=-2147483646
        member=@("CN=Lab Person,$SearchBase", 'CN=Excluded,OU=Other,DC=lab,DC=test')
    }
}
function Get-ADDefaultDomainPasswordPolicy {
    param($Identity, $Server)
    if ($Identity -ne 'DC=lab,DC=test' -or $Server -ne 'dc01.lab.test') { throw 'Unexpected domain' }
    [pscustomobject]@{
        MinPasswordLength=14; ComplexityEnabled=$true; PasswordHistoryCount=24
        MinPasswordAge=[TimeSpan]::FromDays(1); MaxPasswordAge=[TimeSpan]::FromDays(90)
        LockoutThreshold=5; LockoutDuration=[TimeSpan]::FromMinutes(15)
    }
}
Export-ModuleMember -Function Get-ADObject,Get-ADDefaultDomainPasswordPolicy
"""


def test_windows_offline_export(tmp_path):
    shell = shutil.which("pwsh") or shutil.which("powershell")
    if not shell:
        pytest.skip("PowerShell is unavailable")
    module = tmp_path / "ActiveDirectory"
    module.mkdir()
    (module / "ActiveDirectory.psm1").write_text(FIXTURE, encoding="utf-8")
    output = tmp_path / "snapshot.json"
    script = Path(__file__).resolve().parents[1] / "scripts" / "Export-AdGuardianSnapshot.ps1"
    command = [
        shell,
        "-NoProfile",
        "-File",
        str(script),
        "-Server",
        "dc01.lab.test",
        "-Domain",
        "lab.test",
        "-ApprovedOrganizationalUnit",
        "OU=Approved,DC=lab,DC=test",
        "-OutputFile",
        str(output),
        "-IncludeDefaultPasswordPolicy",
        "-Authorized",
    ]
    result = subprocess.run(
        command,
        capture_output=True,
        text=True,
        timeout=20,
        check=False,
        env=os.environ
        | {
            "PSModulePath": str(tmp_path) + os.pathsep + os.getenv("PSModulePath", ""),
            "ADG_EXPORT_SALT": "synthetic-fixture-key-used-only-in-this-test",
        },
    )
    assert result.returncode == 0, result.stderr
    payload = output.read_text(encoding="utf-8")
    assert all(
        value not in payload for value in ("Lab Person", "DC=lab", "Excluded", "100-200-300")
    )
    snapshot = Snapshot.model_validate_json(payload)
    assert not snapshot.synthetic and not snapshot.membership_complete
    assert snapshot.policies[0].min_length == 14
    user = next(node for node in snapshot.nodes if node.kind == "user")
    assert privilege_paths(snapshot)[user.id]
