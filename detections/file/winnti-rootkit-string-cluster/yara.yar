rule TGK_Winnti_Rootkit_String_Cluster
{
    meta:
        id = "DF-0002"
        author = "Elidio Colonna (The Guarded Kernel)"
        description = "Research triage for the Winnti RevivalStone rootkit string set; not an attribution rule"
        date = "2026-10-24"
        modified = "2026-12-05"
        reference = "https://www.lac.co.jp/lacwatch/report/20250213_004283.html"
        mitre_attack = "T1014"
    strings:
        $protocol = "IPSecMiniPort" wide
        $driver = "NDIS.SYS" ascii nocase
        $beep = "\\Device\\Beep" wide
    condition:
        filesize < 5MB and $protocol and $driver and $beep
}
