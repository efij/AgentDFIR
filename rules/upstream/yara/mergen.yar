/*
   Agentic attack detections by ThreatDefence: Mergen
   https://github.com/ThreatDefence/agentic-attack-detections

   Experimental. Written from TiaMEOWS/mergen at 365d7fdc. Tested against the text files of that commit and a synthetic
   firewall audit log. The compiled binary should carry the server and probe strings too (not tested: no release binary was reviewed).
*/

rule Mergen_Source_Or_Binary
{
    meta:
        description = "Mergen source or compiled binary: its server's API-only message and client header, its inject_probe Django marker, its scope firewall switch or its README tag line"
        mitre_att = "T1588.002"
        author = "ThreatDefence"
        date = "2026-12-12"
        reference = "https://github.com/TiaMEOWS/mergen"
        confidence = "high"
    strings:
        $api_only = "API-only mode. Use 'mergen web' for the web interface." ascii
        $header = "x-mergen-directory" ascii
        $ssti = "SSTI_ADD_A = 7919191" ascii
        $firewall = "MERGEN_DISABLE_SCOPE_FIREWALL" ascii
        $guard = "MERGEN_DISABLE_MCP_GUARD" ascii
        $tagline = "Named after Mergen, the divine archer of Turkic mythology" ascii
    condition:
        filesize < 300MB and (any of ($api_only, $ssti, $tagline) or ($header and any of ($firewall, $guard)))
}

rule Mergen_Firewall_Audit_Log
{
    meta:
        description = "Mergen scope firewall audit log (.mergen/firewall-audit.jsonl): one JSON line per tool call it blocked or warned about"
        mitre_att = "T1059"
        author = "ThreatDefence"
        date = "2026-12-12"
        reference = "https://github.com/TiaMEOWS/mergen"
        confidence = "medium"
    strings:
        $line = /\{"time":"20[0-9]{2}-[0-9]{2}-[0-9]{2}T[0-9:.]{8,12}Z","tool":"[a-z_]{2,40}","action":"(blocked|warned)","violations":\[/ ascii
    condition:
        filesize < 100MB and $line at 0
}
