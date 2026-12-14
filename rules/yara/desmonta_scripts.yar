/*
   Desmonta — regras para scripts e cadeias de execução.
   meta.peso alimenta a pontuação da ferramenta; meta.mitre vai para o relatório.
*/

rule PowerShell_Download_Cradle
{
    meta:
        descricao = "PowerShell que baixa e executa conteúdo da internet"
        autor = "Paulo Douglas"
        mitre = "T1059.001"
        peso = 30
    strings:
        $ps = "powershell" nocase
        $d1 = "DownloadString" nocase
        $d2 = "DownloadFile" nocase
        $d3 = "Invoke-WebRequest" nocase
        $d4 = "Net.WebClient" nocase
        $d5 = "Start-BitsTransfer" nocase
        $x1 = "IEX" nocase fullword
        $x2 = "Invoke-Expression" nocase
        $x3 = "Start-Process" nocase
    condition:
        filesize < 5MB and $ps and any of ($d*) and any of ($x*)
}

rule PowerShell_EncodedCommand
{
    meta:
        descricao = "PowerShell com -EncodedCommand e janela oculta"
        mitre = "T1027"
        peso = 25
    strings:
        $ps = "powershell" nocase
        $enc = /\s-(e|en|enc|enco|encodedcommand)\s+[A-Za-z0-9+\/=]{20,}/ nocase
        $hid = /-w(indowstyle)?\s+h(idden)?/ nocase
    condition:
        $ps and $enc and $hid
}

rule JS_VBS_Dropper_Pattern
{
    meta:
        descricao = "Script WSH que cria shell e grava/roda arquivos"
        mitre = "T1059.007"
        peso = 25
    strings:
        $a1 = "WScript.Shell" nocase
        $a2 = "ActiveXObject" nocase
        $a3 = "CreateObject" nocase
        $b1 = ".Run" nocase
        $b2 = ".Exec" nocase
        $c1 = "ADODB.Stream" nocase
        $c2 = "Scripting.FileSystemObject" nocase
        $c3 = "MSXML2.XMLHTTP" nocase
        $c4 = "powershell" nocase
    condition:
        filesize < 2MB and any of ($a*) and any of ($b*) and any of ($c*)
}

rule LOLBin_Download_Abuse
{
    meta:
        descricao = "Binários legítimos do Windows usados para baixar/decodificar payload"
        mitre = "T1105"
        peso = 25
    strings:
        $c1 = /certutil(\.exe)?\s+[^\n]{0,30}-urlcache/ nocase
        $c2 = /certutil(\.exe)?\s+[^\n]{0,10}-decode/ nocase
        $b1 = /bitsadmin(\.exe)?\s+\/transfer/ nocase
        $m1 = /mshta(\.exe)?\s+(https?|vbscript|javascript):/ nocase
        $r1 = /regsvr32(\.exe)?\s+[^\n]{0,30}\/i:https?/ nocase
    condition:
        any of them
}

rule AMSI_Defender_Tampering
{
    meta:
        descricao = "Tentativa de cegar AMSI/Defender antes de rodar o payload"
        mitre = "T1562.001"
        peso = 40
    strings:
        $a1 = "AmsiScanBuffer" nocase
        $a2 = "amsiInitFailed" nocase
        $a3 = "AmsiUtils" nocase
        $d1 = "Set-MpPreference" nocase
        $d2 = "DisableRealtimeMonitoring" nocase
        $d3 = "Add-MpPreference" nocase
        $d4 = "ExclusionPath" nocase
    condition:
        any of ($a*) or ($d1 and $d2) or ($d3 and $d4)
}
