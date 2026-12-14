"""Consulta de reputação por HASH (o arquivo nunca é enviado).

Enviar um arquivo para um serviço público pode vazar dados do cliente e avisar
o atacante de que ele foi descoberto. Por isso só consultamos o SHA-256.

  VirusTotal   -> variável VT_API_KEY      (free: 4 consultas/min)
  MalwareBazaar-> variável ABUSECH_AUTH_KEY (gratuita em auth.abuse.ch)
"""

from __future__ import annotations

import json
import os
import time
import urllib.error
import urllib.parse
import urllib.request

from .models import FileReport

UA = "desmonta/1.0 (triagem de downloads)"


def _get(url: str, headers: dict) -> dict | None:
    req = urllib.request.Request(url, headers={"User-Agent": UA, **headers})
    try:
        with urllib.request.urlopen(req, timeout=20) as resp:
            return json.loads(resp.read())
    except urllib.error.HTTPError as e:
        if e.code == 404:
            return {}
        return {"erro": f"HTTP {e.code}"}
    except (urllib.error.URLError, TimeoutError) as e:
        return {"erro": str(e)}


def virustotal(sha256: str) -> dict | None:
    key = os.environ.get("VT_API_KEY")
    if not key:
        return None
    j = _get(f"https://www.virustotal.com/api/v3/files/{sha256}", {"x-apikey": key})
    if not j or "erro" in j:
        return j or {"conhecido": False}
    a = j.get("data", {}).get("attributes", {})
    stats = a.get("last_analysis_stats", {})
    return {
        "conhecido": True,
        "maliciosos": stats.get("malicious", 0),
        "suspeitos": stats.get("suspicious", 0),
        "total": sum(stats.values()),
        "rotulo": (a.get("popular_threat_classification") or {}).get("suggested_threat_label", ""),
        "primeira_submissao": a.get("first_submission_date"),
        "link": f"https://www.virustotal.com/gui/file/{sha256}",
    }


def malwarebazaar(sha256: str) -> dict | None:
    key = os.environ.get("ABUSECH_AUTH_KEY")
    if not key:
        return None
    data = urllib.parse.urlencode({"query": "get_info", "hash": sha256}).encode()
    req = urllib.request.Request("https://mb-api.abuse.ch/api/v1/", data=data,
                                 headers={"Auth-Key": key, "User-Agent": UA})
    try:
        with urllib.request.urlopen(req, timeout=20) as resp:
            j = json.loads(resp.read())
    except (urllib.error.URLError, TimeoutError) as e:
        return {"erro": str(e)}
    if j.get("query_status") != "ok":
        return {"conhecido": False}
    d = j["data"][0]
    return {"conhecido": True, "familia": d.get("signature"), "tags": d.get("tags"),
            "primeira_vez": d.get("first_seen")}


def enriquecer(relatorios: list[FileReport], maximo: int = 4) -> None:
    feitos = 0
    for r in relatorios:
        if feitos >= maximo:
            break
        vt = virustotal(r.hashes["sha256"])
        mb = malwarebazaar(r.hashes["sha256"])
        if vt is None and mb is None:
            return
        r.detalhes["reputacao"] = {"virustotal": vt, "malwarebazaar": mb}
        if vt and vt.get("maliciosos", 0) >= 5:
            r.add("reputacao", f"VirusTotal: {vt['maliciosos']}/{vt['total']} motores detectam ({vt.get('rotulo', '')})",
                  60, vt["link"])
        elif vt and vt.get("maliciosos", 0) > 0:
            r.add("reputacao", f"VirusTotal: {vt['maliciosos']}/{vt['total']} detecções", 20, vt["link"])
        if mb and mb.get("conhecido"):
            r.add("reputacao", f"MalwareBazaar conhece este arquivo: família {mb.get('familia')}", 60,
                  str(mb.get("tags")))
        feitos += 1
        if vt is not None and feitos < maximo:
            time.sleep(15)  # respeita o limite gratuito do VirusTotal
