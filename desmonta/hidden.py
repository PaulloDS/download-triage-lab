"""Caça a payloads escondidos, codificados ou cifrados dentro de outro arquivo.

Técnicas cobertas:
  * executável embutido em posição != 0 (carving)
  * dados anexados depois do fim lógico de imagens (JPEG/PNG/GIF) e PDFs
  * executável cifrado com XOR de 1 byte (força bruta das 255 chaves)
  * executável codificado em Base64, em hexadecimal ou com bytes invertidos
  * regiões de entropia alta no meio de arquivos "comuns"
"""

from __future__ import annotations

import base64
import binascii
import re

from .hashing import entropy, entropy_profile
from .models import FileReport

DOS_STUB = b"This program cannot be run in DOS mode"
DOS_STUB_ALT = b"This program must be run under Win32"
B64_BLOB_RE = re.compile(rb"[A-Za-z0-9+/]{200,}={0,2}")
HEX_PE_RE = re.compile(rb"4[dD]5[aA]90000300000004000000[fF]{4}")


Payload = tuple[str, bytes]


def _carve_embedded_pe(report: FileReport, data: bytes, out: list[Payload]) -> None:
    for needle in (DOS_STUB, DOS_STUB_ALT):
        start = 1 if report.tipo_real == "pe" else 0
        pos = data.find(needle, start + 0x40)
        while pos != -1:
            mz = data.rfind(b"MZ", max(0, pos - 0x100), pos)
            if mz > 0:
                report.add("oculto", f"Executável PE embutido no offset 0x{mz:x}", 30,
                           f"stub DOS em 0x{pos:x}", "T1027.009")
                report.detalhes.setdefault("pe_embutidos_offsets", []).append(mz)
                out.append((f"[pe-embutido@0x{mz:x}].bin", data[mz:]))
                return
            pos = data.find(needle, pos + 1)


def _xor_bruteforce(report: FileReport, data: bytes, out: list[Payload], limite: int = 8 * 1024 * 1024) -> None:
    """Se o stub do DOS foi cifrado com XOR de 1 byte, ele aparece com uma das 255 chaves."""
    alvo = data[:limite]
    for key in range(1, 256):
        cifrado = bytes(b ^ key for b in DOS_STUB)
        pos = alvo.find(cifrado)
        if pos != -1:
            report.add("oculto", f"Executável cifrado com XOR de 1 byte (chave 0x{key:02x})", 50,
                       f"stub DOS cifrado no offset 0x{pos:x}", "T1027.013")
            mz_cifrado = bytes([0x4D ^ key, 0x5A ^ key])
            mz = alvo.rfind(mz_cifrado, max(0, pos - 0x100), pos)
            inicio = mz if mz != -1 else pos
            report.detalhes["xor_chave"] = f"0x{key:02x}"
            report.detalhes["xor_offset"] = inicio
            out.append((f"[xor-0x{key:02x}@0x{inicio:x}].bin", bytes(b ^ key for b in data[inicio:])))
            return


def _decode_blobs(report: FileReport, data: bytes, out: list[Payload]) -> None:
    for m in B64_BLOB_RE.finditer(data[:16 * 1024 * 1024]):
        blob = m.group()
        try:
            dec = base64.b64decode(blob + b"=" * (-len(blob) % 4), validate=False)
        except (binascii.Error, ValueError):
            continue
        if dec.startswith(b"MZ"):
            report.add("oculto", f"Executável codificado em Base64 (offset 0x{m.start():x}, {len(dec)} bytes)",
                       40, "", "T1027")
            out.append((f"[base64@0x{m.start():x}].bin", dec))
            return
        if dec.startswith(b"PK\x03\x04"):
            report.add("oculto", "ZIP codificado em Base64", 20, f"offset 0x{m.start():x}", "T1027")
            out.append((f"[base64@0x{m.start():x}].zip", dec))
            return
        if dec[:2] == b"\x1f\x8b":
            report.add("oculto", "Dado GZIP codificado em Base64 (payload comprimido)", 20,
                       f"offset 0x{m.start():x}", "T1027")
            out.append((f"[base64@0x{m.start():x}].gz", dec))
            return
    if HEX_PE_RE.search(data):
        report.add("oculto", "Executável PE escrito em hexadecimal (4D5A9000...)", 35, "", "T1027")
    if DOS_STUB[::-1] in data:
        report.add("oculto", "Executável com bytes invertidos (string do stub DOS ao contrário)", 35, "", "T1027")
        fim = data.rfind(b"ZM")
        if fim != -1:
            out.append((f"[invertido@0x{fim:x}].bin", data[: fim + 2][::-1]))


def _trailing_data(report: FileReport, data: bytes, out: list[Payload]) -> None:
    fim = None
    if report.tipo_real == "jpg":
        fim = data.rfind(b"\xff\xd9")
        fim = fim + 2 if fim != -1 else None
    elif report.tipo_real == "png":
        i = data.rfind(b"IEND")
        fim = i + 8 if i != -1 else None
    elif report.tipo_real == "gif":
        i = data.rfind(b"\x00\x3b")
        fim = i + 2 if i != -1 else None
    elif report.tipo_real == "pdf":
        i = data.rfind(b"%%EOF")
        fim = i + 6 if i != -1 else None
    if fim is None:
        return
    extra = data[fim:].strip(b"\r\n\x00 ")
    if len(extra) > 64:
        h = entropy(extra)
        peso = 25 if h > 7.0 or extra[:2] in (b"MZ", b"PK") else 15
        report.add("oculto", f"{len(extra)} bytes escondidos depois do fim do {report.tipo_real.upper()}",
                   peso, f"início: {extra[:16].hex()} | entropia {h:.2f}", "T1027.003")
        report.detalhes["dados_anexados_offset"] = fim
        if extra[:2] in (b"MZ", b"PK") or extra[:4] == b"%PDF":
            out.append((f"[anexado@0x{fim:x}].bin", data[fim:]))


def _entropy_regions(report: FileReport, data: bytes) -> None:
    if report.tipo_real in ("zip", "ooxml", "jar", "apk", "rar", "7z", "gzip", "cab", "png", "jpg", "gif", "pe"):
        return  # já são comprimidos por natureza (PE tem análise por seção)
    perfil = entropy_profile(data)
    report.detalhes["perfil_entropia"] = perfil[:256]
    altos = [i for i, h in enumerate(perfil) if h > 7.4]
    if altos and len(perfil) > 2 and len(altos) < len(perfil):
        report.add("oculto", f"{len(altos)} bloco(s) de 4 KB com entropia > 7.4 dentro de um arquivo comum",
                   15, f"primeiro bloco no offset 0x{altos[0] * 4096:x}", "T1027")


def analyze_hidden(report: FileReport, data: bytes) -> list[Payload]:
    """Retorna os payloads extraídos para que sejam analisados como 'filhos'."""
    out: list[Payload] = []
    _carve_embedded_pe(report, data, out)
    _xor_bruteforce(report, data, out)
    _decode_blobs(report, data, out)
    _trailing_data(report, data, out)
    _entropy_regions(report, data)
    vistos, unicos = set(), []
    for nome, blob in out:
        chave = blob[:4096]
        if chave not in vistos:
            vistos.add(chave)
            unicos.append((nome, blob))
    return unicos
