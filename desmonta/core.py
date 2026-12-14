"""Orquestração: lê o arquivo, identifica, roda os analisadores certos,
abre contêineres recursivamente e calcula a pontuação de risco."""

from __future__ import annotations

import os
from pathlib import Path

from . import analyzers
from .containers import OPENERS, Limits
from .hashing import classify_entropy, entropy, hashes
from .hidden import analyze_hidden
from .identify import EXECUTABLE_EXT, check_name, detect_type
from .models import FileReport
from .strings_ioc import analyze_strings
from .yara_scan import YaraScanner

LIMIAR_SUSPEITO = 25
LIMIAR_ALTO = 60


def veredito(pontos: int) -> str:
    if pontos >= LIMIAR_ALTO:
        return "ALTO RISCO"
    if pontos >= LIMIAR_SUSPEITO:
        return "SUSPEITO"
    if pontos > 0:
        return "BAIXO"
    return "SEM INDÍCIOS"


class Desmonta:
    def __init__(self, regras_yara: str | None = None, senhas: list[str] | None = None,
                 max_profundidade: int = 4):
        self.yara = YaraScanner(regras_yara)
        self.senhas = senhas or []
        self.max_profundidade = max_profundidade

    # ------------------------------------------------------------------ API
    def analisar_caminho(self, caminho: str | os.PathLike) -> list[FileReport]:
        p = Path(caminho)
        if p.is_dir():
            out = []
            for raiz, _, arquivos in os.walk(p):
                for nome in sorted(arquivos):
                    out.append(self.analisar_arquivo(Path(raiz) / nome))
            return out
        return [self.analisar_arquivo(p)]

    def analisar_arquivo(self, caminho: Path) -> FileReport:
        limits = Limits(max_profundidade=self.max_profundidade, senhas=self.senhas)
        try:
            with open(caminho, "rb") as f:
                data = f.read(limits.max_arquivo + 1)
        except OSError as e:
            r = FileReport(caminho=str(caminho))
            r.add("erro", "Não foi possível ler o arquivo", 0, str(e))
            r.veredito = "ERRO"
            return r
        r = self.analisar_bytes(data, str(caminho), 0, limits)
        _motw(r, caminho)
        _pontuar(r)
        return r

    # --------------------------------------------------------------- núcleo
    def analisar_bytes(self, data: bytes, nome: str, profundidade: int, limits: Limits) -> FileReport:
        r = FileReport(caminho=nome, tamanho=len(data), profundidade=profundidade)
        r.hashes = hashes(data)
        r.tipo_real, r.descricao_tipo = detect_type(data, nome)
        r.entropia = round(entropy(data), 3)
        r.detalhes["entropia_classe"] = classify_entropy(r.entropia)
        check_name(r, nome, r.tipo_real)

        if len(data) == 0:
            r.add("identidade", "Arquivo vazio", 0)
            return r

        t = r.tipo_real
        if t == "pe":
            analyzers.analyze_pe(r, data)
        elif t == "ole":
            analyzers.analyze_ole(r, data, nome)
        elif t == "ooxml":
            analyzers.analyze_ooxml(r, data, nome)
        elif t == "pdf":
            analyzers.analyze_pdf(r, data)
        elif t == "rtf":
            analyzers.analyze_rtf(r, data)
        elif t == "lnk":
            analyzers.analyze_lnk(r, data)
        elif t in ("script", "texto"):
            analyzers.analyze_script(r, data)
        elif t in ("elf", "macho"):
            r.add("binario", f"Executável {t.upper()}: use Ghidra/radare2 para engenharia reversa", 5)

        if t not in ("script", "texto", "lnk"):
            analyze_strings(r, data)
        payloads = analyze_hidden(r, data)
        self.yara.scan(r, data)

        if t == "desconhecido" and r.entropia > 7.5 and len(data) > 4096:
            r.add("oculto", "Binário sem formato conhecido e totalmente aleatório (payload cifrado?)", 10, "", "T1027")

        # Payloads escondidos viram "filhos" e passam pela análise completa.
        for nome_p, blob in payloads:
            if profundidade < limits.max_profundidade and len(blob) <= limits.max_arquivo:
                filho = self.analisar_bytes(blob, f"{nome}!/{nome_p}", profundidade + 1, limits)
                filho.detalhes["extraido_por"] = "desmonta (payload escondido)"
                r.filhos.append(filho)

        opener = OPENERS.get(t)
        if opener:
            if profundidade >= limits.max_profundidade:
                r.add("conteiner", "Profundidade máxima atingida (contêiner dentro de contêiner)", 10, "", "T1027")
            else:
                for nome_filho, conteudo in opener(r, data, limits):
                    filho = self.analisar_bytes(conteudo, f"{nome}!/{nome_filho}", profundidade + 1, limits)
                    r.filhos.append(filho)
                _flags_conteiner(r)
        return r


def _flags_conteiner(r: FileReport) -> None:
    execs = [f for f in r.filhos if f.tipo_real == "pe" or f.extensao in EXECUTABLE_EXT]
    if execs and r.tipo_real in ("zip", "iso", "7z", "gzip", "tar"):
        r.add("conteiner", f"Contêiner entrega {len(execs)} arquivo(s) executável(is)/script(s)", 10,
              ", ".join(os.path.basename(f.caminho) for f in execs[:5]), "T1204.002")
    if r.filhos and len(r.filhos) <= 3 and execs and r.tipo_real in ("zip", "iso", "7z"):
        r.add("conteiner", "Poucos arquivos e um deles executável: padrão de entrega de malware", 10, "", "T1566.001")
    if any(f.tipo_real in OPENERS for f in r.filhos):
        r.add("conteiner", "Contêiner dentro de contêiner (camadas para driblar filtros)", 5, "", "T1027")


def _motw(r: FileReport, caminho: Path) -> None:
    """No Windows/NTFS, lê o Mark-of-the-Web (ADS Zone.Identifier)."""
    if os.name != "nt":
        return
    try:
        with open(str(caminho) + ":Zone.Identifier", "r", encoding="utf-8", errors="replace") as f:
            conteudo = f.read()
    except OSError:
        return
    zona = {}
    for linha in conteudo.splitlines():
        if "=" in linha:
            k, v = linha.split("=", 1)
            zona[k.strip()] = v.strip()
    r.detalhes["motw"] = zona
    if zona.get("HostUrl"):
        r.iocs.setdefault("origem_download", []).append(zona["HostUrl"])


def _pontuar(r: FileReport) -> int:
    for f in r.filhos:
        _pontuar(f)
    propria = min(100, sum(a.peso for a in r.achados))
    filhos = max((f.pontuacao for f in r.filhos), default=0)
    r.pontuacao_propria = propria
    r.pontuacao = min(100, max(propria, filhos + (5 if filhos and propria else 0)))
    r.veredito = veredito(r.pontuacao)
    return r.pontuacao


def achatar(r: FileReport) -> list[FileReport]:
    out = [r]
    for f in r.filhos:
        out += achatar(f)
    return out
