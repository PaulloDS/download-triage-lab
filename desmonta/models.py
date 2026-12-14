"""Estruturas de dados compartilhadas por todos os analisadores."""

from __future__ import annotations

from dataclasses import dataclass, field, asdict
from typing import Any


@dataclass
class Finding:
    """Um indício encontrado. `peso` alimenta a pontuação de risco."""

    categoria: str          # ex.: "identidade", "pe", "strings", "yara"
    titulo: str             # frase curta para o relatório
    peso: int = 0           # 0 = apenas informativo
    detalhe: str = ""       # evidência (trecho, valor, offset...)
    mitre: str = ""         # técnica ATT&CK relacionada, quando houver


@dataclass
class FileReport:
    caminho: str                    # caminho exibido (dentro do contêiner, se for o caso)
    tamanho: int = 0
    hashes: dict[str, str] = field(default_factory=dict)
    tipo_real: str = "desconhecido"
    descricao_tipo: str = ""
    extensao: str = ""
    entropia: float = 0.0
    achados: list[Finding] = field(default_factory=list)
    iocs: dict[str, list[str]] = field(default_factory=dict)
    detalhes: dict[str, Any] = field(default_factory=dict)
    filhos: list["FileReport"] = field(default_factory=list)
    profundidade: int = 0
    pontuacao: int = 0
    pontuacao_propria: int = 0
    veredito: str = ""

    def add(self, categoria: str, titulo: str, peso: int = 0, detalhe: str = "", mitre: str = "") -> None:
        self.achados.append(Finding(categoria, titulo, peso, detalhe, mitre))

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)
