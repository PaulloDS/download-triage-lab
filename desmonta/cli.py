"""Linha de comando do Desmonta.

  desmonta scan  <arquivo|pasta>       triagem completa
  desmonta watch <pasta>               monitora a pasta (ex.: Downloads) e gera eventos para o SIEM
  desmonta hex   <arquivo>             hexdump didático (com offset e ASCII)
  desmonta xor   <arquivo> --chave 0x5a [--offset N] -o saida.bin
  desmonta carve <arquivo> --offset N -o saida.bin   recorta um payload embutido
"""

from __future__ import annotations

import argparse
import os
import sys
import time
from pathlib import Path

from . import __version__, report
from .core import Desmonta, LIMIAR_SUSPEITO, achatar

BANNER = r"""
  ____                                _
 |  _ \  ___  ___ _ __ ___   ___  _ _| |_ __ _
 | | | |/ _ \/ __| '_ ` _ \ / _ \| '_ \ __/ _` |
 | |_| |  __/\__ \ | | | | | (_) | | | | || (_| |
 |____/ \___||___/_| |_| |_|\___/|_| |_|\__\__,_|   v{v}
  triagem estática de downloads · nada é executado
"""


def _salvar(caminho: str, conteudo: str) -> None:
    Path(caminho).parent.mkdir(parents=True, exist_ok=True)
    Path(caminho).write_text(conteudo, encoding="utf-8")
    print(f"[+] salvo: {caminho}", file=sys.stderr)


def cmd_scan(a) -> int:
    d = Desmonta(regras_yara=a.regras, senhas=a.senha, max_profundidade=a.profundidade)
    if d.yara.erro:
        print(f"[!] YARA desativado: {d.yara.erro}", file=sys.stderr)
    rels = []
    for alvo in a.alvos:
        rels += d.analisar_caminho(alvo)
    if a.reputacao:
        from .intel import enriquecer
        candidatos = sorted((r for raiz in rels for r in achatar(raiz)), key=lambda r: -r.pontuacao)
        enriquecer(candidatos, a.reputacao)
        from .core import _pontuar
        for r in rels:
            _pontuar(r)
    if not a.quieto:
        print(report.terminal(rels, detalhado=a.detalhado, cor=sys.stdout.isatty() and not a.sem_cor))
    if a.json:
        _salvar(a.json, report.to_json(rels))
    if a.md:
        _salvar(a.md, report.to_markdown(rels))
    if a.html:
        _salvar(a.html, report.to_html(rels))
    if a.ndjson:
        with open(a.ndjson, "a", encoding="utf-8") as f:
            f.write(report.to_ndjson(rels))
        print(f"[+] eventos anexados: {a.ndjson}", file=sys.stderr)
    pior = max((r.pontuacao for r in rels), default=0)
    return 2 if pior >= 60 else 1 if pior >= LIMIAR_SUSPEITO else 0


def cmd_watch(a) -> int:
    d = Desmonta(regras_yara=a.regras)
    pasta = Path(a.pasta)
    vistos: dict[str, float] = {}
    print(f"[*] monitorando {pasta} a cada {a.intervalo}s — eventos em {a.ndjson} (Ctrl+C para sair)")
    primeira = True
    try:
        while True:
            for raiz, _, arquivos in os.walk(pasta):
                for nome in arquivos:
                    p = Path(raiz) / nome
                    if p.suffix.lower() in (".crdownload", ".part", ".tmp", ".partial"):
                        continue  # download ainda em andamento
                    try:
                        mtime = p.stat().st_mtime
                    except OSError:
                        continue
                    if vistos.get(str(p)) == mtime:
                        continue
                    vistos[str(p)] = mtime
                    if primeira and not a.incluir_existentes:
                        continue
                    if time.time() - mtime < 2:
                        vistos.pop(str(p))
                        continue  # espera o arquivo terminar de ser gravado
                    r = d.analisar_arquivo(p)
                    with open(a.ndjson, "a", encoding="utf-8") as f:
                        f.write(report.to_ndjson([r]))
                    print(report.terminal([r], cor=sys.stdout.isatty()).split("\n\nResumo")[0])
            primeira = False
            time.sleep(a.intervalo)
    except KeyboardInterrupt:
        return 0


def cmd_hex(a) -> int:
    with open(a.arquivo, "rb") as f:
        f.seek(a.offset)
        data = f.read(a.tamanho)
    for i in range(0, len(data), 16):
        chunk = data[i:i + 16]
        hexa = " ".join(f"{b:02x}" for b in chunk[:8]) + "  " + " ".join(f"{b:02x}" for b in chunk[8:])
        txt = "".join(chr(b) if 32 <= b < 127 else "." for b in chunk)
        print(f"{a.offset + i:08x}  {hexa:<49} |{txt}|")
    return 0


def _int(v: str) -> int:
    return int(v, 0)


def cmd_xor(a) -> int:
    with open(a.arquivo, "rb") as f:
        f.seek(a.offset)
        data = f.read(a.tamanho if a.tamanho else -1)
    chave = bytes(_int(k) for k in a.chave.split(",")) if "," in a.chave else \
        (bytes.fromhex(a.chave[2:]) if a.chave.lower().startswith("0x") and len(a.chave) > 4 else bytes([_int(a.chave)]))
    out = bytes(b ^ chave[i % len(chave)] for i, b in enumerate(data))
    _gravar_desarmado(a.saida, out)
    return 0


def cmd_carve(a) -> int:
    with open(a.arquivo, "rb") as f:
        f.seek(a.offset)
        data = f.read(a.tamanho if a.tamanho else -1)
    _gravar_desarmado(a.saida, data)
    return 0


def _gravar_desarmado(saida: str, data: bytes) -> None:
    """Grava SEM extensão executável e sem permissão de execução."""
    p = Path(saida)
    if p.suffix.lower() in (".exe", ".dll", ".scr", ".js", ".vbs", ".ps1", ".bat", ".cmd", ".hta", ".lnk"):
        p = p.with_name(p.name + ".desarmado")
    p.write_bytes(data)
    try:
        os.chmod(p, 0o444)
    except OSError:
        pass
    print(f"[+] {len(data)} bytes gravados em {p} (primeiros bytes: {data[:8].hex()})")


def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(prog="desmonta", description="Triagem estática de downloads (Engenharia Reversa + SOC)")
    ap.add_argument("--version", action="version", version=f"desmonta {__version__}")
    sub = ap.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("scan", help="analisa arquivos e pastas")
    s.add_argument("alvos", nargs="+")
    s.add_argument("-d", "--detalhado", action="store_true", help="mostra todos os achados, evidências e IOCs")
    s.add_argument("--json"), s.add_argument("--md"), s.add_argument("--html")
    s.add_argument("--ndjson", help="anexa eventos ECS para o SIEM")
    s.add_argument("--regras", help="pasta de regras YARA (padrão: rules/yara)")
    s.add_argument("--senha", action="append", default=[], help="senha de ZIP/7z (pode repetir)")
    s.add_argument("--profundidade", type=int, default=4, help="contêineres aninhados (padrão 4)")
    s.add_argument("--reputacao", type=int, nargs="?", const=4, default=0,
                   help="consulta o hash no VirusTotal/MalwareBazaar (N arquivos mais suspeitos)")
    s.add_argument("-q", "--quieto", action="store_true")
    s.add_argument("--sem-cor", action="store_true")
    s.set_defaults(func=cmd_scan)

    w = sub.add_parser("watch", help="monitora uma pasta e gera eventos NDJSON")
    w.add_argument("pasta")
    w.add_argument("--ndjson", default="desmonta-eventos.ndjson")
    w.add_argument("--intervalo", type=int, default=5)
    w.add_argument("--incluir-existentes", action="store_true")
    w.add_argument("--regras")
    w.set_defaults(func=cmd_watch)

    h = sub.add_parser("hex", help="hexdump didático")
    h.add_argument("arquivo")
    h.add_argument("--offset", type=_int, default=0)
    h.add_argument("--tamanho", type=_int, default=256)
    h.set_defaults(func=cmd_hex)

    x = sub.add_parser("xor", help="decifra XOR (chave de 1 ou mais bytes)")
    x.add_argument("arquivo")
    x.add_argument("--chave", required=True, help="ex.: 0x5a  |  0x6b6579  |  90,12,255")
    x.add_argument("--offset", type=_int, default=0)
    x.add_argument("--tamanho", type=_int, default=0)
    x.add_argument("-o", "--saida", required=True)
    x.set_defaults(func=cmd_xor)

    c = sub.add_parser("carve", help="recorta bytes a partir de um offset")
    c.add_argument("arquivo")
    c.add_argument("--offset", type=_int, required=True)
    c.add_argument("--tamanho", type=_int, default=0)
    c.add_argument("-o", "--saida", required=True)
    c.set_defaults(func=cmd_carve)
    return ap


def main(argv: list[str] | None = None) -> int:
    a = build_parser().parse_args(argv)
    if a.cmd == "scan" and not a.quieto and sys.stdout.isatty():
        print(BANNER.format(v=__version__))
    return a.func(a)
