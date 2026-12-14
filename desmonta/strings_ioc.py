"""Extração de strings (ASCII e UTF-16LE) e caça a indicadores (IOCs).

Malware precisa guardar em algum lugar o que vai usar: URLs, comandos, chaves
de registro, nomes de arquivos de navegador... Se não estiver cifrado, aparece aqui.
"""

from __future__ import annotations

import ipaddress
import re

from .models import FileReport

ASCII_RE = re.compile(rb"[\x20-\x7e]{5,}")
UTF16_RE = re.compile(rb"(?:[\x20-\x7e]\x00){5,}")


def extract_strings(data: bytes, limite: int = 20000) -> list[str]:
    out = [m.group().decode("ascii") for m in ASCII_RE.finditer(data)]
    out += [m.group().decode("utf-16le") for m in UTF16_RE.finditer(data)]
    return out[:limite]


URL_RE = re.compile(r"\b(?:https?|ftp)://[^\s'\"<>()\x00]{4,200}", re.I)
IP_RE = re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b")
EMAIL_RE = re.compile(r"\b[\w.+-]{2,64}@[\w-]{2,63}\.[a-z]{2,10}\b", re.I)
BTC_RE = re.compile(r"\b(?:bc1[a-z0-9]{39,59}|[13][a-km-zA-HJ-NP-Z1-9]{25,34})\b")
ETH_RE = re.compile(r"\b0x[a-fA-F0-9]{40}\b")
B64_RE = re.compile(r"[A-Za-z0-9+/]{60,}={0,2}")

# (regex, título, peso, técnica MITRE)
BEHAVIOR_RULES: list[tuple[str, str, int, str]] = [
    # Execução / PowerShell
    (r"powershell(\.exe)?[^\n]{0,80}\s-(e|en|enc|enco|encodedcommand)\s", "PowerShell com comando codificado (-enc)", 25, "T1059.001"),
    (r"-w(indowstyle)?\s+hid", "PowerShell com janela oculta", 15, "T1564.003"),
    (r"(-ep|-executionpolicy)\s+bypass", "Bypass da política de execução do PowerShell", 15, "T1059.001"),
    (r"\b(iex|invoke-expression)\b", "Invoke-Expression (executa texto como código)", 15, "T1059.001"),
    (r"downloadstring|downloadfile|downloaddata|invoke-webrequest|\biwr\b|start-bitstransfer|net\.webclient",
     "Função de download (download cradle)", 20, "T1105"),
    (r"frombase64string", "Decodificação Base64 em tempo de execução", 10, "T1140"),
    (r"wscript\.shell|shell\.application|scripting\.filesystemobject", "Objeto COM de execução de comandos", 15, "T1059.005"),
    (r"activexobject|createobject\(", "Criação de objeto ActiveX/COM", 8, "T1059"),
    # LOLBins
    (r"certutil[^\n]{0,40}(-urlcache|-decode)", "certutil usado para baixar/decodificar", 25, "T1105"),
    (r"bitsadmin[^\n]{0,30}/transfer", "bitsadmin baixando arquivo", 20, "T1197"),
    (r"\bmshta(\.exe)?\b", "mshta (executa HTA/script)", 15, "T1218.005"),
    (r"regsvr32[^\n]{0,60}/i:", "regsvr32 com scriptlet remoto (Squiblydoo)", 25, "T1218.010"),
    (r"rundll32[^\n]{0,80}(javascript:|,#?\d|url\.dll)", "rundll32 executando payload", 15, "T1218.011"),
    (r"vssadmin[^\n]{0,20}delete\s+shadows|wmic\s+shadowcopy\s+delete|bcdedit[^\n]{0,30}recoveryenabled\s+no",
     "Apaga cópias de sombra (típico de ransomware)", 40, "T1490"),
    (r"schtasks[^\n]{0,20}/create", "Cria tarefa agendada", 15, "T1053.005"),
    # Persistência
    (r"software\\microsoft\\windows\\currentversion\\(run|runonce)", "Chave de registro Run (inicialização automática)", 20, "T1547.001"),
    (r"\\start menu\\programs\\startup", "Pasta Inicializar", 15, "T1547.001"),
    # Roubo de credenciais (infostealers)
    (r"login data|web data|\\cookies|local state", "Arquivos de senha/cookie de navegador", 20, "T1555.003"),
    (r"wallet\.dat|metamask|exodus|electrum|atomic wallet", "Carteiras de criptomoeda", 20, "T1005"),
    (r"api\.telegram\.org/bot|discord(app)?\.com/api/webhooks", "Canal de exfiltração (Telegram/Discord)", 30, "T1567"),
    (r"\bsmtp\.(gmail|office365|mail)\b", "Envio de dados por SMTP", 10, "T1048"),
    # Evasão
    (r"vboxservice|vboxtray|vmtoolsd|vmware|qemu|sbiedll|wine_get_unix_file_name", "Detecção de máquina virtual/sandbox", 15, "T1497.001"),
    (r"checkremotedebuggerpresent|ntqueryinformationprocess|ollydbg|x64dbg|ida64?\.exe|wireshark\.exe|procmon", "Detecção de debugger/ferramenta de análise", 10, "T1622"),
    (r"amsiscanbuffer|amsiutils|amsiinitfailed", "Tentativa de desligar o AMSI", 35, "T1562.001"),
    (r"set-mppreference[^\n]{0,40}disable|add-mppreference[^\n]{0,30}exclusion", "Desativa/exclui o Windows Defender", 35, "T1562.001"),
    (r"wevtutil\s+cl|clear-eventlog", "Apaga logs de eventos", 30, "T1070.001"),
    # Ransomware
    (r"your files (have been|are) encrypted|\.onion\b|decrypt(or|ion) (key|tool)|readme.*\.txt", "Texto típico de nota de resgate/Tor", 25, "T1486"),
]
_COMPILED = [(re.compile(p, re.I), t, w, m) for p, t, w, m in BEHAVIOR_RULES]

BENIGN_URL_HINTS = ("schemas.openxmlformats.org", "schemas.microsoft.com", "www.w3.org", "purl.org",
                    "ns.adobe.com", "crl.", "ocsp.", "digicert.com", "verisign.com", "microsoft.com/pki",
                    "symantec.com", "sectigo.com", "globalsign", "usertrust.com", "apache.org/licenses",
                    "python.org", "openssl.org", "unicode.org", "gnu.org")


def _valid_ip(ip: str) -> bool:
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    # Números de versão (1.1.0.14, 6.0.2.0...) parecem IPs: descartamos quando todos os octetos são pequenos.
    if max(int(o) for o in ip.split(".")) < 32:
        return False
    return not (addr.is_unspecified or addr.is_reserved or addr.is_loopback)


def scan_text(report: FileReport, texto: str, origem: str = "strings") -> None:
    """Procura comportamentos e IOCs em um bloco de texto."""
    vistos = {f.titulo for f in report.achados}
    for rx, titulo, peso, mitre in _COMPILED:
        m = rx.search(texto)
        if m and titulo not in vistos:
            trecho = texto[max(0, m.start() - 30): m.end() + 50].replace("\n", " ")
            report.add(origem, titulo, peso, trecho.strip()[:160], mitre)
            vistos.add(titulo)

    iocs = report.iocs
    for url in URL_RE.findall(texto):
        url = url.rstrip(".,;)")
        if not any(h in url.lower() for h in BENIGN_URL_HINTS):
            iocs.setdefault("urls", [])
            if url not in iocs["urls"]:
                iocs["urls"].append(url)
    for ip in IP_RE.findall(texto):
        if _valid_ip(ip):
            iocs.setdefault("ips", [])
            if ip not in iocs["ips"]:
                iocs["ips"].append(ip)
    for mail in EMAIL_RE.findall(texto):
        iocs.setdefault("emails", [])
        if mail not in iocs["emails"]:
            iocs["emails"].append(mail)
    for w in BTC_RE.findall(texto) + ETH_RE.findall(texto):
        iocs.setdefault("carteiras", [])
        if w not in iocs["carteiras"]:
            iocs["carteiras"].append(w)
    for k in iocs:
        iocs[k] = iocs[k][:50]


def analyze_strings(report: FileReport, data: bytes) -> list[str]:
    strings = extract_strings(data)
    report.detalhes["total_strings"] = len(strings)
    scan_text(report, "\n".join(strings))
    if report.iocs.get("urls") and report.tipo_real in ("pe", "ole", "ooxml", "lnk", "script", "pdf", "rtf"):
        report.add("strings", f"{len(report.iocs['urls'])} URL(s) embutida(s)", 5,
                   ", ".join(report.iocs["urls"][:3]), "T1071.001")
    if report.iocs.get("ips"):
        report.add("strings", f"{len(report.iocs['ips'])} endereço(s) IP embutido(s)", 5,
                   ", ".join(report.iocs["ips"][:5]))
    if report.iocs.get("carteiras"):
        report.add("strings", "Endereço de carteira de criptomoeda", 10, report.iocs["carteiras"][0])
    return strings
