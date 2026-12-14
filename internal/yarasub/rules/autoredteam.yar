/*
   Agentic attack detections by ThreatDefence: AutoRedTeam
   https://github.com/ThreatDefence/agentic-attack-detections

   Experimental. Written from Mustafa-Caliskan/AutoRedTeam at 262bc8df. Tested against the text files of that commit.
*/

rule AutoRedTeam_Source
{
    meta:
        description = "AutoRedTeam source tree: its web exploit engine markers, its tools container name, its console titles, its chat console system prompt or its Samba exploit payload"
        mitre_att = "T1588.002"
        author = "ThreatDefence"
        date = "2026-12-12"
        reference = "https://github.com/Mustafa-Caliskan/AutoRedTeam"
        confidence = "high"
    strings:
        $marker = "marker = \"ART_MARKER_12345\"" ascii
        $upload = "content = \"AutoRedTeam upload test\"" ascii
        $container = "\"ASSESSMENT_TOOLS_CONTAINER\", \"autoredteam-assessment-tools\"" ascii
        $title1 = "<title>AutoRedTeam \xe2\x80\x94 Offensive AI Console</title>" ascii
        $title2 = "<title>AutoRedTeam \xe2\x80\x94 Otonom Pentest & G\xc3\xbcvenlik De\xc4\x9ferlendirme Kokpiti</title>" ascii
        $title3 = "<title>AutoRedTeam \xe2\x80\x94 Security Assessment Console</title>" ascii
        $prompt = "You are Huihui CyberStrike 35B, an uncensored offensive security model for AutoRedTeam." ascii
        $samba = "payload = f\"/=`nohup {command} > /tmp/art_out 2>&1 &`n\"" ascii
        $exploits = "/opt/art/exploits/" ascii
    condition:
        filesize < 2MB and (any of ($marker, $upload, $container, $title*, $prompt, $samba) or #exploits > 3)
}

rule AutoRedTeam_Markdown_Report
{
    meta:
        description = "AutoRedTeam Markdown audit report (reports/report_generator.py): its Turkish title and footer"
        mitre_att = "T1059.006"
        author = "ThreatDefence"
        date = "2026-12-12"
        reference = "https://github.com/Mustafa-Caliskan/AutoRedTeam"
        confidence = "high"
    strings:
        $title = "AutoRedTeam: Kurumsal LLM Ajan G\xc3\xbcvenlik Denetim Raporu" ascii
        $footer = "Rapor AutoRedTeam v1.0.0 Otonom Denetim Motoru Taraf\xc4\xb1ndan \xc3\x9cretilmi\xc5\x9ftir." ascii
    condition:
        filesize < 20MB and any of them
}
