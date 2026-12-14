"""Identificação do tipo REAL do arquivo pelos magic bytes.

A extensão é escolhida por quem criou o arquivo — inclusive pelo atacante.
Os primeiros bytes (assinatura) dizem o que o arquivo realmente é.
"""

from __future__ import annotations

import io
import os
import unicodedata
import zipfile

from .models import FileReport

# (offset, assinatura, tipo, descrição)
SIGNATURES = [
    (0, b"MZ", "pe", "Executável Windows (PE/MZ)"),
    (0, b"\x7fELF", "elf", "Executável Linux (ELF)"),
    (0, b"\xfe\xed\xfa\xce", "macho", "Executável macOS (Mach-O 32)"),
    (0, b"\xfe\xed\xfa\xcf", "macho", "Executável macOS (Mach-O 64)"),
    (0, b"\xcf\xfa\xed\xfe", "macho", "Executável macOS (Mach-O 64)"),
    (0, b"\xca\xfe\xba\xbe", "macho", "Mach-O universal / classe Java"),
    (0, b"PK\x03\x04", "zip", "Arquivo ZIP"),
    (0, b"PK\x05\x06", "zip", "Arquivo ZIP (vazio)"),
    (0, b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1", "ole", "Documento OLE (Office 97-2003 / MSI)"),
    (0, b"%PDF", "pdf", "Documento PDF"),
    (0, b"{\\rtf", "rtf", "Documento RTF"),
    (0, b"Rar!\x1a\x07", "rar", "Arquivo RAR"),
    (0, b"7z\xbc\xaf\x27\x1c", "7z", "Arquivo 7-Zip"),
    (0, b"\x1f\x8b", "gzip", "Arquivo GZIP"),
    (0, b"MSCF", "cab", "Cabinet da Microsoft (CAB)"),
    (0, b"L\x00\x00\x00\x01\x14\x02\x00", "lnk", "Atalho do Windows (LNK)"),
    (0, b"\x89PNG\r\n\x1a\n", "png", "Imagem PNG"),
    (0, b"\xff\xd8\xff", "jpg", "Imagem JPEG"),
    (0, b"GIF8", "gif", "Imagem GIF"),
    (0, b"dex\n", "dex", "Bytecode Android (DEX)"),
    (0x8001, b"CD001", "iso", "Imagem de disco ISO"),
    (257, b"ustar", "tar", "Arquivo TAR"),
]

# Extensões esperadas para cada tipo real.
EXPECTED_EXT = {
    "pe": {".exe", ".dll", ".sys", ".scr", ".cpl", ".ocx", ".com", ".efi", ".drv", ".mui", ".pyd"},
    "elf": {"", ".so", ".bin", ".elf", ".o", ".run"},
    "zip": {".zip", ".jar", ".apk", ".docx", ".xlsx", ".pptx", ".docm", ".xlsm", ".pptm",
            ".odt", ".ods", ".odp", ".epub", ".whl", ".nupkg", ".vsix", ".xpi", ".crx", ".appx", ".msix"},
    "ooxml": {".docx", ".docm", ".dotx", ".dotm", ".xlsx", ".xlsm", ".xltx", ".xltm",
              ".pptx", ".pptm", ".potx", ".potm", ".ppsx", ".ppsm"},
    "jar": {".jar", ".war", ".ear"},
    "apk": {".apk", ".xapk"},
    "ole": {".doc", ".dot", ".xls", ".xlt", ".ppt", ".pps", ".msi", ".msg", ".pub", ".vsd"},
    "pdf": {".pdf"},
    "rtf": {".rtf", ".doc"},
    "rar": {".rar"},
    "7z": {".7z"},
    "gzip": {".gz", ".tgz"},
    "tar": {".tar"},
    "cab": {".cab"},
    "lnk": {".lnk"},
    "iso": {".iso", ".img"},
    "png": {".png"},
    "jpg": {".jpg", ".jpeg", ".jpe"},
    "gif": {".gif"},
    "macho": {"", ".dylib", ".bundle", ".class"},
    "dex": {".dex"},
}

# Extensões que executam algo com dois cliques no Windows.
EXECUTABLE_EXT = {
    ".exe", ".scr", ".com", ".pif", ".bat", ".cmd", ".vbs", ".vbe", ".js", ".jse", ".wsf", ".wsh",
    ".hta", ".ps1", ".psm1", ".msi", ".msp", ".lnk", ".cpl", ".jar", ".reg", ".inf", ".chm",
    ".application", ".appref-ms", ".url", ".scf", ".iqy", ".slk", ".xll", ".msc", ".gadget",
}

SCRIPT_EXT = {".ps1", ".psm1", ".js", ".jse", ".vbs", ".vbe", ".wsf", ".hta", ".bat", ".cmd",
              ".py", ".sh", ".pl", ".rb", ".php", ".html", ".htm", ".svg", ".xml", ".url", ".reg", ".inf"}

# Extensões que a vítima espera que sejam "inofensivas" (iscas comuns).
DECOY_EXT = {".pdf", ".doc", ".docx", ".xls", ".xlsx", ".jpg", ".jpeg", ".png", ".txt",
             ".mp3", ".mp4", ".zip", ".rar", ".csv", ".ppt", ".pptx", ".gif"}

RTLO = "‮"


def _looks_like_text(data: bytes) -> bool:
    sample = data[:4096]
    if not sample:
        return False
    if sample.startswith((b"\xff\xfe", b"\xfe\xff", b"\xef\xbb\xbf")):
        return True
    if b"\x00" in sample:
        return False
    printable = sum(1 for b in sample if 32 <= b < 127 or b in (9, 10, 13) or b >= 0x80)
    return printable / len(sample) > 0.95


def _refine_zip(data: bytes) -> tuple[str, str]:
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as zf:
            names = zf.namelist()
    except zipfile.BadZipFile:
        return "zip", "Arquivo ZIP (corrompido ou truncado)"
    lower = [n.lower() for n in names]
    if "[content_types].xml" in lower:
        if any(n.startswith("word/") for n in lower):
            return "ooxml", "Documento Word (OOXML)"
        if any(n.startswith("xl/") for n in lower):
            return "ooxml", "Planilha Excel (OOXML)"
        if any(n.startswith("ppt/") for n in lower):
            return "ooxml", "Apresentação PowerPoint (OOXML)"
        return "ooxml", "Documento Office Open XML"
    if "androidmanifest.xml" in lower and "classes.dex" in lower:
        return "apk", "Aplicativo Android (APK)"
    if "meta-inf/manifest.mf" in lower:
        return "jar", "Arquivo Java (JAR)"
    return "zip", "Arquivo ZIP"


def detect_type(data: bytes, nome: str = "") -> tuple[str, str]:
    for offset, sig, kind, desc in SIGNATURES:
        if data[offset:offset + len(sig)] == sig:
            if kind == "pe":
                # Confirma o cabeçalho PE para não confundir com texto que começa com "MZ".
                try:
                    pe_off = int.from_bytes(data[0x3C:0x40], "little")
                    if data[pe_off:pe_off + 4] != b"PE\x00\x00":
                        continue
                except Exception:
                    continue
            if kind == "zip":
                return _refine_zip(data)
            return kind, desc
    if _looks_like_text(data):
        ext = os.path.splitext(nome)[1].lower()
        head = data[:512].lstrip().lower()
        if ext in SCRIPT_EXT:
            return "script", f"Script/texto ({ext})"
        if head.startswith(b"#!"):
            return "script", "Script com shebang"
        if head.startswith((b"<html", b"<!doctype html", b"<svg", b"<?xml")):
            return "script", "HTML/XML (pode conter script)"
        return "texto", "Arquivo de texto"
    return "desconhecido", "Binário sem assinatura conhecida"


def check_name(report: FileReport, nome: str, tipo: str) -> None:
    """Truques de nome: dupla extensão, RTLO, espaços, extensão que não bate com o conteúdo."""
    base = os.path.basename(nome)
    ext = os.path.splitext(base)[1].lower()
    report.extensao = ext
    if base.startswith("[") and "@0x" in base:
        return  # payload extraído pela própria ferramenta: o nome foi dado por nós

    if RTLO in base or any(unicodedata.category(c) == "Cf" for c in base):
        report.add("identidade", "Nome usa caractere Unicode invisível/RTLO para disfarçar a extensão",
                   40, repr(base), "T1036.002")

    partes = base.lower().split(".")
    if len(partes) >= 3:
        penultima = "." + partes[-2].strip()
        if penultima in DECOY_EXT and ext in EXECUTABLE_EXT:
            report.add("identidade", f"Dupla extensão: parece '{penultima}', mas é '{ext}'",
                       35, base, "T1036.007")
    if "  " in base or base.rstrip() != base:
        report.add("identidade", "Nome com espaços em sequência (empurra a extensão real para fora da tela)",
                   10, repr(base), "T1036")

    esperado = EXPECTED_EXT.get(tipo)
    if tipo in ("pe", "elf", "macho") and ext not in (esperado or set()):
        report.add("identidade", f"Conteúdo é executável ({tipo.upper()}), mas a extensão é '{ext or '(nenhuma)'}'",
                   30, "", "T1036.008")
    elif esperado is not None and ext and ext not in esperado and tipo not in ("zip",):
        report.add("identidade", f"Extensão '{ext}' não corresponde ao conteúdo real ({tipo})",
                   15, "", "T1036.008")
    elif tipo in ("script", "texto") and ext in {".jpg", ".jpeg", ".png", ".gif", ".pdf", ".docx", ".xlsx", ".mp4"}:
        report.add("identidade", f"Arquivo é texto/script, mas finge ser '{ext}'", 20, "", "T1036.008")

    if ext in EXECUTABLE_EXT and tipo not in ("pe",):
        report.add("identidade", f"Extensão '{ext}' é executada diretamente pelo Windows", 5)
