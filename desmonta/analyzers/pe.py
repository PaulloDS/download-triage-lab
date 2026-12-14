"""Análise estática de executáveis Windows (formato PE)."""

from __future__ import annotations

import datetime as dt

from ..hashing import entropy
from ..models import FileReport

try:
    import pefile
except ImportError:  # pragma: no cover
    pefile = None

PACKER_SECTIONS = {
    "upx0": "UPX", "upx1": "UPX", "upx2": "UPX", ".aspack": "ASPack", ".adata": "ASPack",
    ".themida": "Themida", ".winlice": "Themida/WinLicense", ".vmp0": "VMProtect", ".vmp1": "VMProtect",
    ".enigma1": "Enigma", ".enigma2": "Enigma", ".petite": "Petite", ".nsp0": "NsPack", ".nsp1": "NsPack",
    "mpress1": "MPRESS", "mpress2": "MPRESS", ".mew": "MEW", ".packed": "genérico", ".pec": "PECompact",
    "pec1": "PECompact", ".mpress1": "MPRESS", ".boom": "The Boomerang", ".y0da": "yoda's Crypter",
}

# API -> (comportamento, peso, MITRE)
SUSPICIOUS_APIS = {
    # Injeção de código em outro processo
    "VirtualAllocEx": ("injeção de processo", 8, "T1055"),
    "WriteProcessMemory": ("injeção de processo", 10, "T1055"),
    "CreateRemoteThread": ("injeção de processo", 12, "T1055"),
    "NtCreateThreadEx": ("injeção de processo", 12, "T1055"),
    "QueueUserAPC": ("injeção de processo", 8, "T1055.004"),
    "SetThreadContext": ("process hollowing", 10, "T1055.012"),
    "NtUnmapViewOfSection": ("process hollowing", 15, "T1055.012"),
    "ZwUnmapViewOfSection": ("process hollowing", 15, "T1055.012"),
    "ResumeThread": ("process hollowing", 2, "T1055.012"),
    # Keylogger / espionagem
    "SetWindowsHookExA": ("keylogging", 10, "T1056.001"),
    "SetWindowsHookExW": ("keylogging", 10, "T1056.001"),
    "GetAsyncKeyState": ("keylogging", 10, "T1056.001"),
    "GetKeyState": ("keylogging", 3, "T1056.001"),
    "BitBlt": ("captura de tela", 3, "T1113"),
    "GetClipboardData": ("leitura da área de transferência", 5, "T1115"),
    # Download / rede
    "URLDownloadToFileA": ("download de arquivo", 12, "T1105"),
    "URLDownloadToFileW": ("download de arquivo", 12, "T1105"),
    "InternetOpenUrlA": ("acesso à internet", 4, "T1071"),
    "InternetOpenUrlW": ("acesso à internet", 4, "T1071"),
    "WinHttpOpen": ("acesso à internet", 3, "T1071"),
    "WSAStartup": ("sockets de rede", 2, "T1095"),
    # Execução
    "WinExec": ("execução de comandos", 8, "T1106"),
    "ShellExecuteA": ("execução de comandos", 3, "T1106"),
    "ShellExecuteW": ("execução de comandos", 3, "T1106"),
    "CreateProcessA": ("execução de comandos", 2, "T1106"),
    "CreateProcessW": ("execução de comandos", 2, "T1106"),
    # Persistência
    "RegSetValueExA": ("alteração do registro", 3, "T1112"),
    "RegSetValueExW": ("alteração do registro", 3, "T1112"),
    "CreateServiceA": ("criação de serviço", 8, "T1543.003"),
    "CreateServiceW": ("criação de serviço", 8, "T1543.003"),
    # Anti-análise
    "IsDebuggerPresent": ("anti-debug", 1, "T1622"),  # presente em quase todo binário MSVC
    "CheckRemoteDebuggerPresent": ("anti-debug", 6, "T1622"),
    "NtQueryInformationProcess": ("anti-debug", 5, "T1622"),
    "OutputDebugStringA": ("anti-debug", 2, "T1622"),
    "GetTickCount": ("checagem de tempo (anti-sandbox)", 1, "T1497.003"),
    # Criptografia (ransomware usa muito)
    "CryptEncrypt": ("criptografia", 5, "T1486"),
    "CryptGenKey": ("criptografia", 4, "T1486"),
    "BCryptEncrypt": ("criptografia", 5, "T1486"),
    "CryptAcquireContextA": ("criptografia", 2, "T1486"),
    # Resolução dinâmica (esconde as APIs reais)
    "GetProcAddress": ("resolução dinâmica de APIs", 2, "T1027.007"),
    "LoadLibraryA": ("resolução dinâmica de APIs", 1, "T1027.007"),
    # Privilégios / credenciais
    "AdjustTokenPrivileges": ("elevação de privilégio", 5, "T1134"),
    "LookupPrivilegeValueA": ("elevação de privilégio", 2, "T1134"),
    "MiniDumpWriteDump": ("dump de memória (LSASS)", 20, "T1003.001"),
    "CryptUnprotectData": ("descriptografa senhas salvas (DPAPI)", 15, "T1555"),
}

# Combinações que contam uma história (mais fortes que APIs isoladas).
COMBOS = [
    ({"VirtualAllocEx", "WriteProcessMemory", "CreateRemoteThread"}, "Trio clássico de injeção de código", 25, "T1055"),
    ({"NtUnmapViewOfSection", "SetThreadContext", "ResumeThread"}, "Sequência de process hollowing", 30, "T1055.012"),
    ({"CryptAcquireContextA", "CryptEncrypt", "FindFirstFileW"}, "Percorre arquivos e cifra (padrão de ransomware)", 20, "T1486"),
]


def _lookup_api(api: str):
    if api in SUSPICIOUS_APIS:
        return SUSPICIOUS_APIS[api]
    if api.endswith("W"):
        return SUSPICIOUS_APIS.get(api[:-1] + "A")
    return None


def analyze_pe(report: FileReport, data: bytes) -> None:
    if pefile is None:
        report.add("pe", "pefile não instalado: análise PE limitada (pip install pefile)")
        return
    try:
        pe = pefile.PE(data=data, fast_load=False)
    except pefile.PEFormatError as e:
        report.add("pe", "Cabeçalho PE malformado (pode ser proposital para quebrar ferramentas)", 15, str(e))
        return

    info: dict = {}
    fh, oh = pe.FILE_HEADER, pe.OPTIONAL_HEADER
    info["arquitetura"] = {0x14C: "x86 (32 bits)", 0x8664: "x64 (64 bits)", 0xAA64: "ARM64"}.get(fh.Machine, hex(fh.Machine))
    info["dll"] = bool(fh.Characteristics & 0x2000)
    info["subsistema"] = {2: "GUI (janela)", 3: "console", 1: "nativo/driver"}.get(oh.Subsystem, str(oh.Subsystem))
    info["entry_point"] = hex(oh.AddressOfEntryPoint)
    info["image_base"] = hex(oh.ImageBase)

    ts = fh.TimeDateStamp
    try:
        data_comp = dt.datetime.fromtimestamp(ts, dt.timezone.utc)
        info["compilado_em"] = data_comp.isoformat()
        if data_comp > dt.datetime.now(dt.timezone.utc) + dt.timedelta(days=1):
            report.add("pe", "Data de compilação no futuro (timestamp forjado)", 10, info["compilado_em"], "T1070.006")
        elif ts == 0 or data_comp.year < 2000:
            report.add("pe", "Data de compilação zerada/antiga (removida ou forjada)", 3, info["compilado_em"])
    except (OverflowError, OSError, ValueError):
        info["compilado_em"] = f"inválido ({ts})"

    # .NET? (diretório COM descriptor)
    com_dir = oh.DATA_DIRECTORY[14] if len(oh.DATA_DIRECTORY) > 14 else None
    info["dotnet"] = bool(com_dir and com_dir.VirtualAddress)
    if info["dotnet"]:
        report.add("pe", "Executável .NET — decompile com dnSpy/ILSpy (código quase legível)", 0)

    # Assinatura digital (Authenticode)
    sec = oh.DATA_DIRECTORY[4]
    info["assinado"] = bool(sec.VirtualAddress and sec.Size)
    if not info["assinado"]:
        report.add("pe", "Executável SEM assinatura digital", 8, "", "T1553.002")
    else:
        report.add("pe", "Possui bloco de assinatura Authenticode (valide no Windows: não basta existir)", 0)

    # Seções
    secoes = []
    entry_sec = None
    for s in pe.sections:
        nome = s.Name.rstrip(b"\x00").decode("latin-1", "replace")
        raw = s.get_data()
        h = round(entropy(raw), 2)
        flags = s.Characteristics
        w, x = bool(flags & 0x80000000), bool(flags & 0x20000000)
        secoes.append({"nome": nome, "virtual_size": s.Misc_VirtualSize, "raw_size": s.SizeOfRawData,
                       "entropia": h, "permissoes": ("R" if flags & 0x40000000 else "-") + ("W" if w else "-") + ("X" if x else "-")})
        if s.contains_rva(oh.AddressOfEntryPoint):
            entry_sec = nome
        packer = PACKER_SECTIONS.get(nome.lower())
        if packer:
            report.add("pe", f"Seção '{nome}' indica packer {packer}", 20, "", "T1027.002")
        if w and x:
            report.add("pe", f"Seção '{nome}' é gravável E executável (código que se reescreve)", 15, "", "T1027.002")
        if h > 7.2 and s.SizeOfRawData > 1024:
            report.add("pe", f"Seção '{nome}' com entropia {h} (comprimida/cifrada)", 15, "", "T1027.002")
        if s.SizeOfRawData == 0 and s.Misc_VirtualSize > 0x10000 and x:
            report.add("pe", f"Seção '{nome}' vazia no disco mas grande na memória (será preenchida ao descompactar)",
                       15, f"virtual={s.Misc_VirtualSize}", "T1027.002")
    info["secoes"] = secoes
    info["secao_entry_point"] = entry_sec
    if entry_sec and entry_sec.lower() not in (".text", "code", ".code", "text", ".itext", "init"):
        report.add("pe", f"Entry point fora da seção de código (está em '{entry_sec}')", 10, "", "T1027.002")

    # Imports
    imports: dict[str, list[str]] = {}
    for entry in getattr(pe, "DIRECTORY_ENTRY_IMPORT", []):
        dll = entry.dll.decode("latin-1", "replace").lower()
        imports[dll] = [i.name.decode("latin-1", "replace") if i.name else f"ord_{i.ordinal}" for i in entry.imports]
    todas = {f for funcs in imports.values() for f in funcs}
    info["dlls_importadas"] = sorted(imports)
    info["total_imports"] = len(todas)
    try:
        info["imphash"] = pe.get_imphash()
    except Exception:
        info["imphash"] = ""
    if not info["dotnet"] and len(todas) < 10:
        report.add("pe", f"Apenas {len(todas)} função(ões) importada(s) — típico de executável empacotado", 15,
                   ", ".join(sorted(todas))[:160], "T1027.002")

    comportamentos: dict[str, list[str]] = {}
    pesos: dict[str, int] = {}
    mitres: dict[str, str] = {}
    normalizadas = set()
    for api in todas:
        hit = _lookup_api(api)
        if hit:
            comp, peso, mitre = hit
            comportamentos.setdefault(comp, []).append(api)
            pesos[comp] = pesos.get(comp, 0) + peso
            mitres[comp] = mitre
        normalizadas.add(api[:-1] + "A" if api.endswith("W") and api[:-1] + "A" in SUSPICIOUS_APIS else api)
    for comp, apis in sorted(comportamentos.items()):
        report.add("pe-api", f"APIs de {comp}", min(20, pesos[comp]), ", ".join(sorted(apis)), mitres[comp])
    for combo, titulo, peso, mitre in COMBOS:
        if combo <= (todas | normalizadas):
            report.add("pe-api", titulo, peso, ", ".join(sorted(combo)), mitre)
    info["apis_suspeitas"] = comportamentos

    # Overlay: dados depois da última seção (instaladores, droppers, configs cifradas)
    overlay_off = pe.get_overlay_data_start_offset()
    if overlay_off:
        overlay = data[overlay_off:]
        if info["assinado"] and sec.VirtualAddress == overlay_off:
            overlay = overlay[sec.Size:]
        if len(overlay) > 512:
            h = entropy(overlay)
            info["overlay"] = {"offset": hex(overlay_off), "tamanho": len(overlay), "entropia": round(h, 2)}
            msg = f"Overlay de {len(overlay)} bytes no fim do arquivo (entropia {h:.2f})"
            peso = 10 if h > 7.2 else 3
            if overlay[:2] == b"MZ":
                msg, peso = "Overlay contém OUTRO executável (dropper)", 25
            report.add("pe", msg, peso, "", "T1027.009")

    # Recursos
    recursos = []
    raiz = getattr(pe, "DIRECTORY_ENTRY_RESOURCE", None)
    for rtype in (raiz.entries if raiz else []):
        tipo = str(rtype.name) if rtype.name else pefile.RESOURCE_TYPE.get(rtype.struct.Id, str(rtype.struct.Id))
        for rid in getattr(getattr(rtype, "directory", None), "entries", []):
            for lang in getattr(getattr(rid, "directory", None), "entries", []):
                d = lang.data.struct
                blob = pe.get_data(d.OffsetToData, min(d.Size, 4 * 1024 * 1024))
                recursos.append({"tipo": tipo, "tamanho": d.Size, "entropia": round(entropy(blob), 2)})
                if blob[:2] == b"MZ":
                    report.add("pe", f"Recurso '{tipo}' contém outro executável", 25, "", "T1027.009")
                elif d.Size > 50_000 and entropy(blob) > 7.5 and tipo not in ("RT_ICON", "RT_GROUP_ICON", "RT_BITMAP", "RT_MANIFEST"):
                    report.add("pe", f"Recurso '{tipo}' grande e cifrado ({d.Size} bytes)", 15, "", "T1027")
    info["recursos"] = recursos[:40]

    # Informações de versão (metadados que o autor declarou)
    versao = {}
    for fi in getattr(pe, "FileInfo", []) or []:
        for entry in fi:
            for st in getattr(entry, "StringTable", []):
                for k, v in st.entries.items():
                    versao[k.decode("latin-1", "replace")] = v.decode("latin-1", "replace")
    info["versao"] = versao
    original = versao.get("OriginalFilename", "").lower()
    if original and report.caminho.lower().split("/")[-1] != original and original.endswith((".exe", ".dll")):
        report.add("pe", f"Nome original declarado é '{versao['OriginalFilename']}' (arquivo foi renomeado)", 3)

    # TLS callbacks rodam ANTES do entry point — truque anti-debug
    if hasattr(pe, "DIRECTORY_ENTRY_TLS") and pe.DIRECTORY_ENTRY_TLS.struct.AddressOfCallBacks:
        report.add("pe", "Possui TLS callbacks (código que roda antes do entry point)", 5, "", "T1622")

    report.detalhes["pe"] = info
    pe.close()
