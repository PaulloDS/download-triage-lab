import base64
import io
import subprocess
import sys
import zipfile
from pathlib import Path

import pytest

RAIZ = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(RAIZ))

from desmonta.core import Desmonta, achatar  # noqa: E402
from desmonta.containers import Limits  # noqa: E402
from desmonta.hashing import entropy  # noqa: E402
from desmonta.identify import detect_type  # noqa: E402
from desmonta.analyzers.scripts import deobfuscate  # noqa: E402


@pytest.fixture(scope="session")
def amostras(tmp_path_factory):
    pasta = tmp_path_factory.mktemp("amostras")
    subprocess.run([sys.executable, "-I", str(RAIZ / "samples" / "gerar_amostras.py"), str(pasta), "--eicar"], check=True)
    return pasta


@pytest.fixture(scope="session")
def d():
    return Desmonta()


def _por_nome(rels, nome):
    return next(r for r in rels if r.caminho.endswith(nome))


def _titulos(r):
    return " | ".join(a.titulo for f in achatar(r) for a in f.achados)


def test_magic_bytes():
    assert detect_type(b"%PDF-1.7 ...")[0] == "pdf"
    assert detect_type(b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1" + b"\x00" * 100)[0] == "ole"
    assert detect_type(b"MZ texto qualquer sem cabecalho PE")[0] != "pe"
    assert detect_type(b"Write-Host oi", "a.ps1")[0] == "script"


def test_entropia():
    assert entropy(b"\x00" * 1000) == 0
    assert 7.9 < entropy(bytes(range(256)) * 50) <= 8


def test_powershell_enc_revertido():
    cmd = base64.b64encode("Invoke-WebRequest http://x.invalid".encode("utf-16le")).decode()
    rev = deobfuscate(f"powershell -nop -enc {cmd}")
    assert any("Invoke-WebRequest" in c for _, c in rev)


def test_concatenacao_desfeita():
    rev = deobfuscate('var p = "Wsc" + "ript" + ".Sh" + "ell";')
    assert any("wscript.shell" in c.lower() for _, c in rev)


def test_zip_slip_nao_escapa(d):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr("../../Windows/evil.txt", "x")
    r = d.analisar_bytes(buf.getvalue(), "slip.zip", 0, Limits())
    assert "path traversal" in _titulos(r)


def test_arquivo_limpo_sem_indicios(amostras, d):
    r = d.analisar_arquivo(amostras / "01_nota_fiscal.txt")
    assert r.veredito == "SEM INDÍCIOS"


def test_dupla_extensao(amostras, d):
    r = d.analisar_arquivo(amostras / "02_fatura.pdf.exe")
    assert "Dupla extensão" in _titulos(r)
    assert r.tipo_real == "pe"


def test_pdf_ofuscado(amostras, d):
    r = d.analisar_arquivo(amostras / "03_boleto.pdf")
    t = _titulos(r)
    assert "#hex" in t and "JavaScript" in t


def test_zip_aninhado_chega_no_js(amostras, d):
    r = d.analisar_arquivo(amostras / "09_entrega.zip")
    nomes = [f.caminho for f in achatar(r)]
    assert any(n.endswith("nota_fiscal_2026.js") for n in nomes)
    assert r.veredito == "ALTO RISCO"


def test_template_injection(amostras, d):
    assert "template injection" in _titulos(d.analisar_arquivo(amostras / "05_contrato.docx"))


def test_texto_disfarcado_de_jpg(amostras, d):
    assert "finge ser '.jpg'" in _titulos(d.analisar_arquivo(amostras / "06_foto_ferias.jpg"))


def test_xor_no_png_recupera_o_mesmo_executavel(amostras, d):
    original = d.analisar_arquivo(amostras / "02_fatura.pdf.exe").hashes["sha256"]
    r = d.analisar_arquivo(amostras / "07_wallpaper.png")
    filhos = [f for f in achatar(r) if "xor-0x5a" in f.caminho]
    assert filhos and filhos[0].hashes["sha256"] == original


def test_base64_recupera_o_mesmo_executavel(amostras, d):
    original = d.analisar_arquivo(amostras / "02_fatura.pdf.exe").hashes["sha256"]
    r = d.analisar_arquivo(amostras / "10_config.txt")
    assert any(f.hashes["sha256"] == original for f in achatar(r)[1:])


def test_lnk_e_iso(amostras, d):
    assert "interpretador" in _titulos(d.analisar_arquivo(amostras / "13_curriculo.pdf.lnk"))
    iso = amostras / "14_documentos.iso"
    if iso.exists():
        r = d.analisar_arquivo(iso)
        assert "MOTW" in _titulos(r)
        assert any(f.tipo_real == "lnk" for f in achatar(r))


def test_dados_aleatorios_nao_viram_alarme(amostras, d):
    r = d.analisar_arquivo(amostras / "08_dados.bin")
    assert r.veredito in ("BAIXO", "SEM INDÍCIOS")


def test_cli_gera_relatorios(amostras, tmp_path):
    saida = subprocess.run(
        [sys.executable, "-m", "desmonta", "scan", str(amostras), "-q",
         "--json", str(tmp_path / "r.json"), "--html", str(tmp_path / "r.html"),
         "--md", str(tmp_path / "r.md"), "--ndjson", str(tmp_path / "e.ndjson")],
        cwd=RAIZ, capture_output=True, text=True)
    assert saida.returncode == 2  # há itens de alto risco
    for n in ("r.json", "r.html", "r.md", "e.ndjson"):
        assert (tmp_path / n).stat().st_size > 100
