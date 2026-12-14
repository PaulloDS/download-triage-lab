"""Scripts (PowerShell, JS, VBS, BAT, HTA...) e atalhos LNK.

Scripts quase sempre chegam ofuscados. Aqui medimos sinais de ofuscação e
tentamos uma DESOFUSCAÇÃO ESTÁTICA (sem executar nada):
  * PowerShell -EncodedCommand (Base64 de UTF-16LE)
  * Base64 genérico
  * String.fromCharCode(...) / [char]NN / Chr(NN)
  * concatenações "pow"+"er"+"shell"
"""

from __future__ import annotations

import base64
import binascii
import re

from ..models import FileReport
from ..strings_ioc import scan_text

ENC_RE = re.compile(r"-(?:e|en|enc|enco|encod|encode|encoded|encodedc\w*)\s+([A-Za-z0-9+/=]{20,})", re.I)
B64_RE = re.compile(r"['\"]([A-Za-z0-9+/]{40,}={0,2})['\"]")
CHARCODE_RE = re.compile(r"fromcharcode\(([\d\s,]+)\)", re.I)
PSCHAR_RE = re.compile(r"\[char\]\s*(\d{2,3})", re.I)
VBCHR_RE = re.compile(r"chrw?\(\s*(\d{2,3})\s*\)", re.I)
CONCAT_RE = re.compile(r"(['\"])([^'\"\n]{1,12})\1\s*\+\s*(['\"])([^'\"\n]{1,12})\3")


def _decode_text(data: bytes) -> str:
    if data.startswith(b"\xff\xfe"):
        return data[2:].decode("utf-16le", "replace")
    if data.startswith(b"\xfe\xff"):
        return data[2:].decode("utf-16be", "replace")
    return data.decode("utf-8", "replace").lstrip("﻿")


def deobfuscate(texto: str) -> list[tuple[str, str]]:
    """Retorna [(técnica, texto revelado)]."""
    revelado = []
    for m in ENC_RE.finditer(texto):
        try:
            dec = base64.b64decode(m.group(1)).decode("utf-16le")
            revelado.append(("PowerShell -EncodedCommand (Base64 + UTF-16LE)", dec))
        except (binascii.Error, UnicodeDecodeError, ValueError):
            pass
    for m in B64_RE.finditer(texto):
        try:
            raw = base64.b64decode(m.group(1))
        except (binascii.Error, ValueError):
            continue
        for enc in ("utf-8", "utf-16le"):
            try:
                dec = raw.decode(enc)
            except UnicodeDecodeError:
                continue
            if dec and sum(c.isprintable() or c in "\r\n\t" for c in dec) / len(dec) > 0.95:
                revelado.append((f"Base64 ({enc})", dec))
                break
        else:
            if raw[:2] == b"MZ":
                revelado.append(("Base64 -> executável PE", f"<PE de {len(raw)} bytes>"))
    for m in CHARCODE_RE.finditer(texto):
        try:
            revelado.append(("String.fromCharCode", "".join(chr(int(n)) for n in m.group(1).split(",") if n.strip())))
        except ValueError:
            pass
    ps = PSCHAR_RE.findall(texto)
    if len(ps) >= 6:
        revelado.append(("[char]NN do PowerShell", "".join(chr(int(n)) for n in ps)))
    vb = VBCHR_RE.findall(texto)
    if len(vb) >= 6:
        revelado.append(("Chr(NN) do VBScript", "".join(chr(int(n)) for n in vb)))
    juntou = texto
    for _ in range(6):
        novo = CONCAT_RE.sub(lambda m: m.group(1) + m.group(2) + m.group(4) + m.group(1), juntou)
        if novo == juntou:
            break
        juntou = novo
    if juntou != texto:
        revelado.append(("Concatenação de strings desfeita", juntou[:4000]))
    return revelado


def analyze_script(report: FileReport, data: bytes) -> None:
    texto = _decode_text(data)
    linhas = texto.splitlines() or [""]
    maior = max(len(l) for l in linhas)
    report.detalhes["script"] = {"linhas": len(linhas), "maior_linha": maior}

    if maior > 1000:
        report.add("script", f"Linha com {maior} caracteres (código esmagado/ofuscado)", 10, "", "T1027")
    simbolos = sum(texto.count(c) for c in "+^`$[](){}%")
    if len(texto) > 200 and simbolos / len(texto) > 0.12:
        report.add("script", "Densidade alta de símbolos (+ ^ ` $ []) — ofuscação", 15, f"{simbolos / len(texto):.0%}", "T1027")
    if texto.count("`") > 10 and re.search(r"\w`\w", texto):
        report.add("script", "Acentos graves dentro de palavras (p`ow`er`shell) — ofuscação PowerShell", 15, "", "T1027")
    if re.search(r"\beval\s*\(|new\s+function\s*\(|execute(global)?\s*\(", texto, re.I):
        report.add("script", "Executa texto como código (eval/Execute)", 15, "", "T1059")

    scan_text(report, texto, "script")

    revelado = deobfuscate(texto)
    if revelado:
        report.add("script", f"{len(revelado)} camada(s) de ofuscação revertida(s) estaticamente", 10,
                   ", ".join(t for t, _ in revelado), "T1140")
        report.detalhes["desofuscado"] = [{"tecnica": t, "conteudo": c[:4000]} for t, c in revelado]
        for _, c in revelado:
            scan_text(report, c, "desofuscado")


def analyze_lnk(report: FileReport, data: bytes) -> None:
    """Atalho .lnk: o que importa é o ALVO e os ARGUMENTOS."""
    textos = [m.group().decode("utf-16le") for m in re.finditer(rb"(?:[\x20-\x7e]\x00){4,}", data)]
    textos += [m.group().decode("ascii") for m in re.finditer(rb"[\x20-\x7e]{6,}", data)]
    alvo = " | ".join(textos)
    report.detalhes["lnk_strings"] = textos[:30]
    if len(data) > 10_000:
        report.add("lnk", f"Atalho de {len(data)} bytes (atalhos normais têm ~1-3 KB: pode carregar payload)", 20, "", "T1027")
    if re.search(r"powershell|cmd\.exe|mshta|wscript|cscript|rundll32|regsvr32|certutil|bitsadmin|conhost", alvo, re.I):
        report.add("lnk", "Atalho aponta para interpretador/LOLBin em vez de um documento", 30,
                   alvo[:200], "T1204.002")
    if re.search(r"\s{40,}", alvo):
        report.add("lnk", "Argumentos com muitos espaços (escondem o comando na janela de propriedades)", 15, "", "T1036")
    scan_text(report, alvo, "lnk")
