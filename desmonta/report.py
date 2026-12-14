"""Saídas: terminal, JSON, Markdown, HTML e NDJSON (formato ECS para SIEM)."""

from __future__ import annotations

import datetime as dt
import html
import json
import os
import socket

from . import __version__
from .core import achatar
from .models import FileReport

CORES = {"ALTO RISCO": "\033[1;31m", "SUSPEITO": "\033[1;33m", "BAIXO": "\033[36m",
         "SEM INDÍCIOS": "\033[32m", "ERRO": "\033[35m"}
RESET = "\033[0m"


def _cor(v: str, usar: bool) -> str:
    return f"{CORES.get(v, '')}{v}{RESET}" if usar else v


def terminal(relatorios: list[FileReport], detalhado: bool = False, cor: bool = True) -> str:
    linhas = []
    for raiz in relatorios:
        for r in achatar(raiz):
            pad = "    " * r.profundidade
            nome = r.caminho.split("!/")[-1] if r.profundidade else r.caminho
            prefixo = "└─ " if r.profundidade else ""
            linhas.append(f"{pad}{prefixo}[{_cor(r.veredito or '-', cor)} {r.pontuacao:>3}] {nome}")
            linhas.append(f"{pad}   {r.descricao_tipo} | {r.tamanho} bytes | entropia {r.entropia} | sha256 {r.hashes.get('sha256', '')[:16]}…")
            achados = sorted(r.achados, key=lambda a: -a.peso)
            for a in achados if detalhado else [a for a in achados if a.peso >= 10][:6]:
                mitre = f" [{a.mitre}]" if a.mitre else ""
                det = f" → {a.detalhe}" if a.detalhe and detalhado else ""
                linhas.append(f"{pad}   +{a.peso:<3} {a.titulo}{mitre}{det}")
            if detalhado:
                for item in r.detalhes.get("desofuscado", []):
                    linhas.append(f"{pad}   ▸ desofuscado ({item['tecnica']}): {item['conteudo'][:200]!r}")
                for k, v in r.iocs.items():
                    linhas.append(f"{pad}   IOC {k}: {', '.join(v[:5])}")
        linhas.append("")
    todos = [r for raiz in relatorios for r in achatar(raiz)]
    resumo = {}
    for raiz in relatorios:
        resumo[raiz.veredito] = resumo.get(raiz.veredito, 0) + 1
    linhas.append(f"Resumo: {len(relatorios)} item(ns) de topo, {len(todos)} arquivo(s) analisado(s) no total — " +
                  ", ".join(f"{k}: {v}" for k, v in sorted(resumo.items())))
    return "\n".join(linhas)


def to_json(relatorios: list[FileReport]) -> str:
    return json.dumps({"ferramenta": "desmonta", "versao": __version__,
                       "gerado_em": dt.datetime.now(dt.timezone.utc).isoformat(),
                       "resultados": [r.to_dict() for r in relatorios]}, ensure_ascii=False, indent=2)


def to_ndjson(relatorios: list[FileReport], minimo: int = 0) -> str:
    """Um evento por arquivo, com nomes de campo do Elastic Common Schema.
    Pronto para Filebeat/Elastic Agent ingerir e virar alerta no Kibana."""
    host = socket.gethostname()
    agora = dt.datetime.now(dt.timezone.utc).isoformat()
    out = []
    for raiz in relatorios:
        for r in achatar(raiz):
            if r.pontuacao < minimo:
                continue
            ev = {
                "@timestamp": agora,
                "event": {"kind": "alert" if r.pontuacao >= 25 else "event", "category": ["file", "malware"],
                          "type": ["info"], "module": "desmonta", "risk_score": r.pontuacao,
                          "outcome": "success"},
                "host": {"hostname": host},
                "file": {"path": r.caminho, "name": os.path.basename(r.caminho.split("!/")[-1]),
                         "extension": r.extensao.lstrip("."), "size": r.tamanho, "type": r.tipo_real,
                         "hash": {"md5": r.hashes.get("md5"), "sha1": r.hashes.get("sha1"),
                                  "sha256": r.hashes.get("sha256")}},
                "desmonta": {"veredito": r.veredito, "entropia": r.entropia,
                             "achados": [a.titulo for a in r.achados if a.peso > 0][:20]},
                "threat": {"technique": {"id": sorted({a.mitre for a in r.achados if a.mitre})}},
                "rule": {"name": "desmonta-triagem", "ruleset": "desmonta"},
            }
            if r.iocs.get("urls"):
                ev["threat"]["indicator"] = {"url": {"full": r.iocs["urls"][:10]}}
            out.append(json.dumps(ev, ensure_ascii=False))
    return "\n".join(out) + ("\n" if out else "")


def to_markdown(relatorios: list[FileReport]) -> str:
    md = [f"# Relatório de triagem — Desmonta {__version__}",
          f"_Gerado em {dt.datetime.now().strftime('%d/%m/%Y %H:%M')}_\n",
          "| Veredito | Pontos | Arquivo | Tipo real | SHA-256 |", "|---|---|---|---|---|"]
    for raiz in relatorios:
        for r in achatar(raiz):
            md.append(f"| {r.veredito} | {r.pontuacao} | `{r.caminho}` | {r.descricao_tipo} | `{r.hashes.get('sha256', '')}` |")
    for raiz in relatorios:
        for r in achatar(raiz):
            if not any(a.peso for a in r.achados):
                continue
            md.append(f"\n## `{r.caminho}` — {r.veredito} ({r.pontuacao})\n")
            md.append(f"- Tipo real: {r.descricao_tipo} | extensão: `{r.extensao or '-'}` | entropia: {r.entropia}")
            md.append(f"- MD5 `{r.hashes['md5']}` · SHA-1 `{r.hashes['sha1']}`\n")
            md.append("| Peso | Achado | MITRE | Evidência |\n|---|---|---|---|")
            for a in sorted(r.achados, key=lambda a: -a.peso):
                ev = a.detalhe.replace("|", "\\|")[:120]
                md.append(f"| {a.peso} | {a.titulo} | {a.mitre} | {ev} |")
            for item in r.detalhes.get("desofuscado", []):
                md.append(f"\n**Desofuscado — {item['tecnica']}:**\n```\n{item['conteudo'][:1500]}\n```")
            if r.detalhes.get("macro_vba"):
                md.append(f"\n**Macro VBA extraída:**\n```vb\n{r.detalhes['macro_vba'][:3000]}\n```")
            if r.iocs:
                md.append("\n**IOCs:**")
                for k, v in r.iocs.items():
                    md.append(f"- {k}: " + ", ".join(f"`{x}`" for x in v[:20]))
    return "\n".join(md) + "\n"


def to_html(relatorios: list[FileReport]) -> str:
    e = html.escape
    cards = []
    for raiz in relatorios:
        for r in achatar(raiz):
            cls = {"ALTO RISCO": "alto", "SUSPEITO": "susp", "BAIXO": "baixo"}.get(r.veredito, "ok")
            linhas = "".join(
                f"<tr><td class='p'>+{a.peso}</td><td>{e(a.titulo)}</td><td>{e(a.mitre)}</td><td><code>{e(a.detalhe[:160])}</code></td></tr>"
                for a in sorted(r.achados, key=lambda a: -a.peso))
            extra = ""
            for item in r.detalhes.get("desofuscado", []):
                extra += f"<details><summary>Desofuscado: {e(item['tecnica'])}</summary><pre>{e(item['conteudo'][:3000])}</pre></details>"
            if r.detalhes.get("macro_vba"):
                extra += f"<details><summary>Macro VBA extraída</summary><pre>{e(r.detalhes['macro_vba'][:5000])}</pre></details>"
            if r.iocs:
                extra += "<div class='iocs'>" + "".join(
                    f"<b>{e(k)}</b>: " + ", ".join(f"<code>{e(x)}</code>" for x in v[:15]) + "<br>" for k, v in r.iocs.items()) + "</div>"
            if "pe" in r.detalhes:
                sec = r.detalhes["pe"].get("secoes", [])
                extra += "<details><summary>Seções PE</summary><table><tr><th>Seção</th><th>Perm.</th><th>Raw</th><th>Virtual</th><th>Entropia</th></tr>" + "".join(
                    f"<tr><td>{e(s['nome'])}</td><td>{s['permissoes']}</td><td>{s['raw_size']}</td><td>{s['virtual_size']}</td><td>{s['entropia']}</td></tr>" for s in sec) + "</table></details>"
            cards.append(f"""
<section class="card {cls}" style="margin-left:{r.profundidade * 28}px">
  <header><span class="badge">{e(r.veredito)} · {r.pontuacao}</span><h2>{e(r.caminho)}</h2></header>
  <p class="meta">{e(r.descricao_tipo)} · {r.tamanho} bytes · entropia {r.entropia} · <code>{e(r.hashes.get('sha256', ''))}</code></p>
  {'<table><tr><th>Peso</th><th>Achado</th><th>MITRE</th><th>Evidência</th></tr>' + linhas + '</table>' if linhas else '<p class="meta">Nenhum indício.</p>'}
  {extra}
</section>""")
    return f"""<!DOCTYPE html><html lang="pt-BR"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1"><title>Desmonta — relatório de triagem</title>
<style>
body{{background:#0b0f0c;color:#d7e3da;font:14px/1.5 ui-monospace,Consolas,monospace;margin:0;padding:32px}}
h1{{color:#3ddc84;margin:0 0 4px}} h2{{font-size:14px;margin:0;word-break:break-all}}
.sub{{color:#7f9486;margin-bottom:24px}}
.card{{background:#111813;border:1px solid #1f2b22;border-left:4px solid #3ddc84;border-radius:8px;padding:14px 18px;margin-bottom:12px}}
.card.alto{{border-left-color:#ff4d4d}} .card.susp{{border-left-color:#ffb020}} .card.baixo{{border-left-color:#4db8ff}}
header{{display:flex;gap:12px;align-items:center}} .badge{{background:#1f2b22;padding:2px 8px;border-radius:4px;white-space:nowrap;font-weight:bold}}
.alto .badge{{background:#4d1414;color:#ff9a9a}} .susp .badge{{background:#4d3a0a;color:#ffd27a}}
.meta{{color:#7f9486;margin:6px 0}} table{{border-collapse:collapse;width:100%;margin-top:6px}}
td,th{{border-bottom:1px solid #1f2b22;padding:4px 6px;text-align:left;vertical-align:top}} th{{color:#7f9486;font-weight:normal}}
td.p{{color:#3ddc84;width:40px}} code{{color:#a8d8b9;word-break:break-all}} pre{{background:#070a08;padding:10px;overflow:auto;white-space:pre-wrap}}
summary{{cursor:pointer;color:#3ddc84;margin-top:8px}} .iocs{{margin-top:8px}}
</style></head><body>
<h1>Desmonta · relatório de triagem</h1>
<div class="sub">versão {__version__} · {dt.datetime.now().strftime('%d/%m/%Y %H:%M')} · análise estática — nenhum arquivo foi executado</div>
{''.join(cards)}
</body></html>"""
