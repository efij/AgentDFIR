/*
   Agentic attack detections by ThreatDefence: Echidna
   https://github.com/ThreatDefence/agentic-attack-detections

   Experimental. Written from Echidna-Pentest/Echidna at 711128bd. Tested against the text files of that commit and a
   synthetic shell history file.
*/

rule Echidna_Source
{
    meta:
        description = "Echidna API server, web console or CLI source: its terminal prompt, its package names, its agent configuration or its command template file"
        mitre_att = "T1588.002"
        author = "ThreatDefence"
        date = "2026-12-12"
        reference = "https://github.com/Echidna-Pentest/Echidna"
        confidence = "high"
    strings:
        $prompt = "const promptname = username + \"@ECHIDNA$\"" ascii
        $api = "\"name\": \"echidnaapi\"" ascii
        $web = "\"name\": \"echidna-web\"" ascii
        $agent = "\"validationScript\": \"./commands/agent_validation.py\"" ascii
        $cli = "A client of the red team tools Echidna" ascii
        $template = "[Echidna]\npattern:" ascii
    condition:
        filesize < 5MB and any of them
}

rule Echidna_Shell_History
{
    meta:
        description = "Shell history of an account that ran Echidna's API server: every Echidna terminal is a bash started with PS1=<user>@ECHIDNA$"
        mitre_att = "T1059.004"
        author = "ThreatDefence"
        date = "2026-12-12"
        reference = "https://github.com/Echidna-Pentest/Echidna"
        confidence = "high"
    strings:
        $ps1 = /(^|\n)PS1=[A-Za-z0-9._-]{1,64}@ECHIDNA\$\s*(\n|$)/ ascii
    condition:
        filesize < 50MB and $ps1
}
