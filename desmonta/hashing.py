"""Hashes e entropia — a "impressão digital" e o "nível de bagunça" do arquivo."""

from __future__ import annotations

import hashlib
import math
from collections import Counter


def hashes(data: bytes) -> dict[str, str]:
    return {
        "md5": hashlib.md5(data).hexdigest(),
        "sha1": hashlib.sha1(data).hexdigest(),
        "sha256": hashlib.sha256(data).hexdigest(),
    }


def entropy(data: bytes) -> float:
    """Entropia de Shannon em bits por byte (0 a 8).

    ~0-1   dados repetitivos (zeros, padding)
    ~4-5   texto/código-fonte
    ~5-6.5 código de máquina normal
    ~7.2+  comprimido ou criptografado (packer, ZIP, payload cifrado)
    """
    if not data:
        return 0.0
    n = len(data)
    return -sum(c / n * math.log2(c / n) for c in Counter(data).values())


def entropy_profile(data: bytes, bloco: int = 4096) -> list[float]:
    """Entropia por bloco: mostra ONDE está a região cifrada dentro do arquivo."""
    return [round(entropy(data[i:i + bloco]), 2) for i in range(0, len(data), bloco)]


def classify_entropy(h: float) -> str:
    if h >= 7.2:
        return "muito alta (comprimido/cifrado)"
    if h >= 6.5:
        return "alta"
    if h >= 4.0:
        return "normal"
    return "baixa"
