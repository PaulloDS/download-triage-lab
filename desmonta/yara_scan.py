"""Varredura com regras YARA (pasta rules/yara)."""

from __future__ import annotations

from pathlib import Path

from .models import FileReport

try:
    import yara
except ImportError:  # pragma: no cover
    yara = None

import os

# Ordem: variável DESMONTA_REGRAS > pasta rules/yara do repositório (instalação editável)
DEFAULT_RULES = Path(os.environ.get("DESMONTA_REGRAS") or Path(__file__).resolve().parent.parent / "rules" / "yara")


class YaraScanner:
    def __init__(self, pasta: Path | None = None):
        self.rules = None
        self.erro = ""
        pasta = Path(pasta) if pasta else DEFAULT_RULES
        if yara is None:
            self.erro = "yara-python não instalado"
            return
        arquivos = {p.stem: str(p) for p in sorted(pasta.glob("*.yar*"))} if pasta.exists() else {}
        if not arquivos:
            self.erro = f"nenhuma regra em {pasta}"
            return
        self.rules = yara.compile(filepaths=arquivos)
        self.total = len(arquivos)

    def scan(self, report: FileReport, data: bytes) -> None:
        if not self.rules:
            return
        try:
            matches = self.rules.match(data=data, timeout=30)
        except Exception as e:
            report.add("yara", "Erro na varredura YARA", 0, str(e))
            return
        for m in matches:
            meta = m.meta
            peso = int(meta.get("peso", 20))
            strings = []
            for s in m.strings[:3]:
                for inst in s.instances[:1]:
                    strings.append(f"{s.identifier}@0x{inst.offset:x}")
            report.add("yara", f"Regra YARA: {m.rule}", peso,
                       f"{meta.get('descricao', '')} [{', '.join(strings)}]".strip(), meta.get("mitre", ""))
