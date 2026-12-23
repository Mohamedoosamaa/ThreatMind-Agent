/*
  TreatMind baseline rules. They cover a few well-known, low-ambiguity patterns so
  the scanners work before an operator supplies a rule set. Point
  TREATMIND_YARA_RULES at a maintained rule set for production use.
*/

rule TreatMind_EICAR_Test_File
{
    meta:
        description = "Industry-standard harmless antivirus test string (EICAR)."
        severity = "high"
    strings:
        $eicar = "$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"
    condition:
        $eicar
}

rule TreatMind_Encoded_PowerShell
{
    meta:
        description = "PowerShell started with an encoded command and a hidden window."
        severity = "high"
    strings:
        $ps = "powershell" nocase
        $encoded = /-e(nc|ncodedcommand)\s+[A-Za-z0-9+\/=]{40,}/ nocase
        $hidden = /-w(indowstyle)?\s+hidden/ nocase
    condition:
        $ps and $encoded and $hidden
}

rule TreatMind_Ransomware_Recovery_Inhibition
{
    meta:
        description = "Commands that delete backups or disable recovery."
        severity = "critical"
    strings:
        $vss = /vssadmin(\.exe)?\s+delete\s+shadows/ nocase
        $wbadmin = /wbadmin(\.exe)?\s+delete\s+catalog/ nocase
        $bcd = /bcdedit(\.exe)?\s+\/set\s+\S+\s+recoveryenabled\s+no/ nocase
    condition:
        2 of them
}

rule TreatMind_Bash_Reverse_Shell
{
    meta:
        description = "Interactive shell redirected to a network socket."
        severity = "high"
    strings:
        $tcp = /(ba)?sh\s+-i\s+>&\s*\/dev\/tcp\/[0-9.]+\/[0-9]+/
    condition:
        $tcp
}
