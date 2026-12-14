"""Documentos: Office (OLE e OOXML), RTF e PDF.

Documento não é "só texto": pode carregar macro VBA, objeto embutido,
JavaScript (PDF) ou buscar um template remoto com a macro (template injection).
"""

from __future__ import annotations

import io
import re
import zipfile

from ..models import FileReport

try:
    from oletools.olevba import VBA_Parser
except Exception:  # pragma: no cover
    VBA_Parser = None

AUTOEXEC = re.compile(rb"(auto_?open|autoexec|autoclose|document_open|document_close|workbook_open|"
                      rb"workbook_activate|auto_close|document_beforeclose|presentation_?open)", re.I)
VBA_SUSP = [
    (rb"shell\s*\(|wscript\.shell|shell\.application", "Macro executa comandos (Shell)", 20, "T1059.005"),
    (rb"createobject", "Macro cria objetos COM", 8, "T1059.005"),
    (rb"urldownloadtofile|xmlhttp|winhttp|msxml2", "Macro baixa arquivos da internet", 20, "T1105"),
    (rb"powershell", "Macro chama PowerShell", 20, "T1059.001"),
    (rb"chr\(|chrw\(|strreverse|replace\(", "Macro monta strings caractere a caractere (ofuscação)", 8, "T1027"),
    (rb"environ\(|\\appdata\\|\\temp\\", "Macro grava em pastas temporárias/AppData", 8, "T1074"),
    (rb"callbyname|executeexcel4macro|application\.run", "Execução indireta (CallByName/XLM)", 15, "T1059"),
    (rb"virtualalloc|rtlmovememory|createthread", "Macro injeta shellcode via API do Windows", 35, "T1055"),
]


def _scan_vba_bytes(report: FileReport, blob: bytes, origem: str) -> None:
    report.add("documento", f"Contém projeto de macro VBA ({origem})", 20, "", "T1137")
    m = AUTOEXEC.search(blob)
    if m:
        report.add("documento", f"Macro roda sozinha ao abrir ({m.group().decode(errors='replace')})", 25, "", "T1204.002")
    for rx, titulo, peso, mitre in VBA_SUSP:
        if re.search(rx, blob, re.I):
            report.add("documento", titulo, peso, "", mitre)


def _olevba(report: FileReport, data: bytes, nome: str) -> bool:
    """Usa o olevba (oletools) quando disponível: ele DESCOMPRIME o código VBA."""
    if VBA_Parser is None:
        return False
    try:
        vp = VBA_Parser(nome or "documento", data=data)
    except Exception:
        return False
    try:
        if not vp.detect_vba_macros():
            return True
        codigo = []
        for _, _, vba_nome, src in vp.extract_macros():
            codigo.append(f"' ==== {vba_nome} ====\n{src}")
        fonte = "\n".join(codigo)
        report.detalhes["macro_vba"] = fonte[:20000]
        _scan_vba_bytes(report, fonte.encode("utf-8", "replace"), "código extraído pelo olevba")
        for tipo, palavra, desc in vp.analyze_macros():
            if tipo in ("IOC",):
                report.iocs.setdefault("macro_iocs", []).append(palavra)
        return True
    finally:
        vp.close()


def analyze_ole(report: FileReport, data: bytes, nome: str) -> None:
    if _olevba(report, data, nome):
        pass
    elif b"V\x00B\x00A\x00" in data or b"_VBA_PROJECT" in data or b"Attribute VB_" in data:
        _scan_vba_bytes(report, data, "detecção por bytes")
    if b"Ole10Native" in data or b"O\x00l\x00e\x001\x000\x00N\x00a\x00t\x00i\x00v\x00e" in data:
        report.add("documento", "Objeto OLE embutido (pode ser um executável/script anexado)", 20, "", "T1027.006")
    if b"\x00E\x00q\x00u\x00a\x00t\x00i\x00o\x00n" in data or b"Equation.3" in data:
        report.add("documento", "Objeto Equation Editor (CVE-2017-11882)", 30, "", "T1203")


def analyze_ooxml(report: FileReport, data: bytes, nome: str) -> None:
    with zipfile.ZipFile(io.BytesIO(data)) as zf:
        nomes = zf.namelist()
        lower = [n.lower() for n in nomes]
        if any(n.endswith("vbaproject.bin") for n in lower):
            if not _olevba(report, data, nome):
                blob = zf.read(nomes[[n.endswith("vbaproject.bin") for n in lower].index(True)])
                _scan_vba_bytes(report, blob, "vbaProject.bin")
        if any("embeddings/" in n for n in lower):
            emb = [n for n in nomes if "embeddings/" in n.lower()]
            report.add("documento", f"{len(emb)} objeto(s) embutido(s) no documento", 10, ", ".join(emb[:5]), "T1027.006")
        for n in nomes:
            if not n.lower().endswith(".rels"):
                continue
            rels = zf.read(n).decode("utf-8", "replace")
            for alvo in re.findall(r'Target="([^"]+)"[^>]*TargetMode="External"', rels) + \
                        re.findall(r'TargetMode="External"[^>]*Target="([^"]+)"', rels):
                low = alvo.lower()
                if "attachedtemplate" in rels.lower() or low.endswith((".dotm", ".dotx", ".dot")):
                    report.add("documento", "Template remoto (template injection): baixa a macro ao abrir", 35,
                               alvo, "T1221")
                elif low.startswith(("http", "\\\\", "file:")) and "oleobject" in rels.lower():
                    report.add("documento", "Objeto OLE remoto (pode explorar MSHTML/Follina)", 35, alvo, "T1203")
                elif low.startswith("mhtml:") or "ms-msdt:" in low:
                    report.add("documento", "Link para protocolo perigoso (mhtml/ms-msdt)", 40, alvo, "T1203")
                else:
                    report.iocs.setdefault("urls", [])
                    if alvo not in report.iocs["urls"]:
                        report.iocs["urls"].append(alvo)
        for n in nomes:
            if n.lower().startswith("xl/macrosheets/"):
                report.add("documento", "Planilha de macro Excel 4.0 (XLM) — macro antiga, muito usada por malware", 30, n, "T1059")
                break
        report.detalhes["ooxml_partes"] = nomes[:80]


def analyze_rtf(report: FileReport, data: bytes) -> None:
    low = data.lower()
    if b"\\objdata" in low or b"\\object" in low:
        report.add("documento", "RTF com objeto embutido (\\objdata)", 20, "", "T1027.006")
    if b"equation.3" in low or b"0002ce02" in low:
        report.add("documento", "RTF aciona Equation Editor (CVE-2017-11882)", 35, "", "T1203")
    if low.count(b"\\bin") > 3 or re.search(rb"[0-9a-f]{2000,}", low):
        report.add("documento", "RTF com grande bloco hexadecimal (shellcode/objeto escondido)", 15, "", "T1027")


PDF_KEYS = {
    b"/JavaScript": ("PDF contém JavaScript", 20, "T1059.007"),
    b"/JS": ("PDF contém código JS", 10, "T1059.007"),
    b"/OpenAction": ("PDF executa uma ação ao abrir (/OpenAction)", 10, "T1204.002"),
    b"/AA": ("PDF tem ações automáticas (/AA)", 8, "T1204.002"),
    b"/Launch": ("PDF tenta executar programa externo (/Launch)", 35, "T1204.002"),
    b"/EmbeddedFile": ("PDF carrega arquivo anexado (/EmbeddedFile)", 15, "T1027.006"),
    b"/RichMedia": ("PDF com Flash/RichMedia", 15, "T1203"),
    b"/XFA": ("PDF com formulário XFA", 5, "T1203"),
    b"/SubmitForm": ("PDF envia formulário para fora", 5, "T1056"),
    b"/URI": ("PDF contém links", 0, ""),
    b"/ObjStm": ("PDF usa object streams (pode esconder objetos)", 3, "T1027"),
}


def _normalize_pdf_names(data: bytes) -> bytes:
    """/J#61vaScript == /JavaScript. Ofuscação clássica de nomes em PDF."""
    def rep(m):
        return bytes([int(m.group(1), 16)])
    return re.sub(rb"#([0-9a-fA-F]{2})", rep, data)


def analyze_pdf(report: FileReport, data: bytes) -> None:
    norm = _normalize_pdf_names(data)
    if norm != data and re.search(rb"/[A-Za-z]*#[0-9a-fA-F]{2}", data):
        report.add("documento", "Nomes de objetos PDF ofuscados com #hex (ex.: /J#61vaScript)", 20, "", "T1027")
    contagem = {}
    for chave, (titulo, peso, mitre) in PDF_KEYS.items():
        n = len(re.findall(re.escape(chave) + rb"(?![A-Za-z])", norm))
        contagem[chave.decode()] = n
        if n:
            report.add("documento", titulo, peso, f"{n} ocorrência(s)", mitre)
    report.detalhes["pdf_palavras_chave"] = contagem
    js = re.findall(rb"/JS\s*\((.{0,400}?)\)", norm, re.S)
    if js:
        report.detalhes["pdf_js_trechos"] = [j.decode("latin-1", "replace") for j in js[:5]]
    if contagem.get("/JavaScript") and contagem.get("/OpenAction"):
        report.add("documento", "Combinação JavaScript + OpenAction: código roda assim que o PDF abre", 15, "", "T1204.002")
    streams = len(re.findall(rb"\bstream\b", norm))
    report.detalhes["pdf_streams"] = streams
