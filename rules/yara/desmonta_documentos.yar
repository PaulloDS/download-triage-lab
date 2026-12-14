/*
   Desmonta — regras para documentos (Office, PDF, RTF) e atalhos.
*/

rule Office_Macro_AutoExec
{
    meta:
        descricao = "Documento Office com macro que roda sozinha e chama o sistema"
        mitre = "T1204.002"
        peso = 30
    strings:
        $a1 = "AutoOpen" nocase
        $a2 = "Document_Open" nocase
        $a3 = "Workbook_Open" nocase
        $a4 = "Auto_Open" nocase
        $s1 = "Shell" nocase
        $s2 = "WScript" nocase
        $s3 = "CreateObject" nocase
        $s4 = "URLDownloadToFile" nocase
    condition:
        (uint32(0) == 0xE011CFD0 or uint32(0) == 0x04034B50) and any of ($a*) and any of ($s*)
}

rule Office_Template_Injection
{
    meta:
        descricao = "Documento OOXML que busca template remoto (attachedTemplate externo)"
        mitre = "T1221"
        peso = 35
    strings:
        $t = "attachedTemplate" ascii
        $e = "TargetMode=\"External\"" ascii
    condition:
        all of them
}

rule PDF_Conteudo_Ativo
{
    meta:
        descricao = "PDF com JavaScript/Launch disparado na abertura"
        mitre = "T1204.002"
        peso = 25
    strings:
        $js1 = "/JavaScript"
        $js2 = "/JS"
        $o1 = "/OpenAction"
        $o2 = "/AA"
        $l = "/Launch"
    condition:
        uint32(0) == 0x46445025 and ((any of ($js*) and any of ($o*)) or $l)
}

rule RTF_Exploit_Equation
{
    meta:
        descricao = "RTF com objeto Equation Editor (CVE-2017-11882 / CVE-2018-0802)"
        mitre = "T1203"
        peso = 40
    strings:
        $rtf = "{\\rt"
        $o = "\\objdata" nocase
        $e1 = "Equation.3" nocase
        $e2 = "0002CE02" nocase
        $e3 = "4571756174696f6e2e33" nocase
    condition:
        $rtf at 0 and $o and any of ($e*)
}

rule LNK_Executa_Interpretador
{
    meta:
        descricao = "Atalho .lnk que chama PowerShell/cmd/mshta"
        mitre = "T1204.002"
        peso = 30
    strings:
        $p1 = "powershell" nocase wide ascii
        $p2 = "cmd.exe" nocase wide ascii
        $p3 = "mshta" nocase wide ascii
        $p4 = "wscript" nocase wide ascii
        $p5 = "conhost" nocase wide ascii
    condition:
        uint32(0) == 0x0000004C and any of them
}

rule HTML_Smuggling
{
    meta:
        descricao = "HTML que monta um arquivo em memória (Blob) e força o download"
        mitre = "T1027.006"
        peso = 30
    strings:
        $b1 = "new Blob(" nocase
        $b2 = "msSaveOrOpenBlob" nocase
        $d1 = ".download" nocase
        $d2 = "createObjectURL" nocase
        $d3 = "atob(" nocase
    condition:
        filesize < 10MB and any of ($b*) and 2 of ($d*)
}
