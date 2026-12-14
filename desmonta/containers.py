"""Abertura de contêineres (ZIP, TAR, GZIP, ISO, 7z) EM MEMÓRIA.

Nada é gravado em disco nem executado. Limites protegem contra zip bombs
e contra path traversal ("../../Windows/System32/...").
"""

from __future__ import annotations

import gzip
import io
import posixpath
import tarfile
import zipfile
from dataclasses import dataclass, field

from .models import FileReport

try:
    import pycdlib
except ImportError:  # pragma: no cover
    pycdlib = None
try:
    import py7zr
except ImportError:  # pragma: no cover
    py7zr = None

SENHAS_COMUNS = ["infected", "malware", "virus", "1234", "123", "senha", "password"]


@dataclass
class Limits:
    max_profundidade: int = 4
    max_arquivo: int = 150 * 1024 * 1024
    max_total: int = 600 * 1024 * 1024
    max_itens: int = 3000
    senhas: list[str] = field(default_factory=list)
    usado: int = 0
    itens: int = 0


def _nome_seguro(nome: str, report: FileReport) -> str:
    norm = posixpath.normpath(nome.replace("\\", "/"))
    if norm.startswith(("../", "/")) or norm == ".." or ":" in norm.split("/")[0]:
        report.add("conteiner", "Caminho com path traversal dentro do arquivo compactado", 30, nome, "T1222")
    return norm.lstrip("./") or nome


def _orcamento(report: FileReport, limits: Limits, tamanho: int, nome: str) -> bool:
    if tamanho > limits.max_arquivo:
        report.add("conteiner", f"Item grande demais para triagem em memória: {nome} ({tamanho} bytes)", 5)
        return False
    if limits.usado + tamanho > limits.max_total or limits.itens >= limits.max_itens:
        report.add("conteiner", "Limite de extração atingido — análise parcial (possível zip bomb)", 10, "", "T1499")
        return False
    limits.usado += tamanho
    limits.itens += 1
    return True


def open_zip(report: FileReport, data: bytes, limits: Limits):
    try:
        zf = zipfile.ZipFile(io.BytesIO(data))
    except zipfile.BadZipFile as e:
        report.add("conteiner", "ZIP corrompido", 5, str(e))
        return
    with zf:
        infos = [i for i in zf.infolist() if not i.is_dir()]
        report.detalhes["conteiner_itens"] = len(infos)
        cifrados = [i for i in infos if i.flag_bits & 0x1]
        if cifrados:
            report.add("conteiner", f"{len(cifrados)} item(ns) protegido(s) por senha — antivírus não consegue olhar dentro",
                       20, "", "T1027.013")
        for info in infos:
            nome = _nome_seguro(info.filename, report)
            if info.compress_size and info.file_size / max(info.compress_size, 1) > 200 and info.file_size > 50_000_000:
                report.add("conteiner", f"Taxa de compressão absurda em {nome} (zip bomb)", 25, "", "T1499")
                continue
            if not _orcamento(report, limits, info.file_size, nome):
                break
            try:
                if info.flag_bits & 0x1:
                    conteudo = None
                    for senha in limits.senhas + SENHAS_COMUNS:
                        try:
                            conteudo = zf.read(info, pwd=senha.encode())
                            report.add("conteiner", f"Senha do ZIP descoberta: '{senha}'", 5, nome)
                            break
                        except (RuntimeError, zipfile.BadZipFile, ValueError):
                            continue
                    if conteudo is None:
                        report.add("conteiner", f"Não foi possível abrir {nome} (senha desconhecida ou AES)", 5,
                                   "use --senha")
                        continue
                else:
                    conteudo = zf.read(info)
            except (NotImplementedError, RuntimeError, zipfile.BadZipFile, OSError) as e:
                report.add("conteiner", f"Falha ao ler {nome}", 0, str(e))
                continue
            yield nome, conteudo


def open_tar(report: FileReport, data: bytes, limits: Limits):
    try:
        tf = tarfile.open(fileobj=io.BytesIO(data))
    except tarfile.TarError as e:
        report.add("conteiner", "TAR corrompido", 5, str(e))
        return
    with tf:
        for m in tf.getmembers():
            if m.issym() or m.islnk():
                report.add("conteiner", f"Link simbólico no TAR: {m.name} -> {m.linkname}", 5)
                continue
            if not m.isfile():
                continue
            nome = _nome_seguro(m.name, report)
            if not _orcamento(report, limits, m.size, nome):
                break
            f = tf.extractfile(m)
            if f:
                yield nome, f.read()


def open_gzip(report: FileReport, data: bytes, limits: Limits):
    try:
        conteudo = gzip.decompress(data[: limits.max_arquivo])
    except (OSError, EOFError) as e:
        report.add("conteiner", "GZIP corrompido", 5, str(e))
        return
    if _orcamento(report, limits, len(conteudo), "conteúdo"):
        nome = posixpath.basename(report.caminho.split("!/")[-1])
        yield (nome[:-3] if nome.lower().endswith(".gz") else nome + ".out"), conteudo


def open_iso(report: FileReport, data: bytes, limits: Limits):
    report.add("conteiner", "Imagem ISO entregue como download: técnica clássica para driblar o Mark-of-the-Web (MOTW)",
               15, "", "T1553.005")
    if pycdlib is None:
        report.add("conteiner", "pycdlib não instalado: conteúdo do ISO não analisado", 0)
        return
    iso = pycdlib.PyCdlib()
    try:
        iso.open_fp(io.BytesIO(data))
    except Exception as e:
        report.add("conteiner", "ISO ilegível", 5, str(e))
        return
    try:
        facade = iso.get_joliet_facade() if iso.has_joliet() else iso.get_iso9660_facade()
        for dirname, _, files in facade.walk("/"):
            for f in files:
                caminho = posixpath.join(dirname, f)
                buf = io.BytesIO()
                try:
                    facade.get_file_from_iso_fp(buf, caminho if iso.has_joliet() else caminho)
                except Exception:
                    continue
                conteudo = buf.getvalue()
                if not _orcamento(report, limits, len(conteudo), caminho):
                    return
                yield caminho.lstrip("/").split(";")[0], conteudo
    finally:
        iso.close()


def open_7z(report: FileReport, data: bytes, limits: Limits):
    if py7zr is None:
        report.add("conteiner", "py7zr não instalado: conteúdo do 7z não analisado", 0)
        return
    for senha in [None] + limits.senhas + SENHAS_COMUNS:
        try:
            with py7zr.SevenZipFile(io.BytesIO(data), password=senha) as z:
                if senha is None and z.needs_password():
                    report.add("conteiner", "7z protegido por senha", 20, "", "T1027.013")
                    continue
                conteudos = z.readall() or {}
                for nome, bio in conteudos.items():
                    blob = bio.read()
                    if not _orcamento(report, limits, len(blob), nome):
                        return
                    yield _nome_seguro(nome, report), blob
                return
        except Exception:
            continue
    report.add("conteiner", "Não foi possível abrir o 7z", 5)


OPENERS = {"zip": open_zip, "jar": open_zip, "apk": open_zip, "tar": open_tar,
           "gzip": open_gzip, "iso": open_iso, "7z": open_7z}
