<div align="center">

<img src="docs/assets/banner.png" alt="Desmonta — triagem de downloads" width="100%">

# Download Triage Lab · **Desmonta**

**O arquivo que você baixou é malicioso?** Esta ferramenta responde com evidência.<br>
Ela desmonta qualquer download até os bytes, encontra o que está **escondido ou cifrado** lá dentro e transforma o achado em **detecção para o SOC**.

![Python](https://img.shields.io/badge/Python-3.10%2B-3ddc84?style=flat-square&logo=python&logoColor=white)
![YARA](https://img.shields.io/badge/YARA-21%20regras-3ddc84?style=flat-square)
![Sigma](https://img.shields.io/badge/Sigma-5%20regras-3ddc84?style=flat-square)
![MITRE ATT&CK](https://img.shields.io/badge/MITRE-ATT%26CK-ff5555?style=flat-square)
![Elastic](https://img.shields.io/badge/Elastic-ECS-4db8ff?style=flat-square&logo=elastic&logoColor=white)
![Testes](https://img.shields.io/badge/testes-16%20passando-3ddc84?style=flat-square)
![Licença](https://img.shields.io/badge/licen%C3%A7a-MIT-7f9486?style=flat-square)

[Demonstração](#-veja-funcionando) ·
[Começar](#-comece-em-2-minutos) ·
[Como funciona](#-como-funciona-por-dentro) ·
[Comandos](#-comandos) ·
[Amostras](#-laboratório-com-amostras-inertes) ·
[SOC](#-do-arquivo-ao-alerta-no-siem) ·
[Apostila](#-apostila-15-capítulos--6-laboratórios) ·
[**Para empresas**](#-para-empresas-triagem-como-serviço)

</div>

---

## 🎬 Veja funcionando

<div align="center">

<img src="docs/assets/demo-xor.gif" alt="Executável escondido dentro de um PNG sendo encontrado e decifrado" width="85%">

*Um executável cifrado com XOR, escondido depois do fim de uma imagem PNG, sendo encontrado, decifrado e comparado pelo hash.*

📼 **[Vídeo completo (1min55, 1080p)](docs/assets/desmonta-video.mp4)**

</div>

---

## 🧭 Por que este projeto existe

Todo dia alguém baixa um `boleto.pdf`, um `curriculo.docx` ou uma `foto.jpg` que **não é o que diz ser**. A extensão é escolhida por quem criou o arquivo — inclusive pelo atacante. O que diz a verdade são **os bytes**.

O Desmonta automatiza a primeira hora de trabalho de um analista de SOC diante de um download suspeito:

| Pergunta do analista | O que o Desmonta faz |
|---|---|
| Isso é mesmo um PDF? | Lê os *magic bytes*, compara com a extensão e pega dupla extensão, RTLO e disfarces |
| Tem algo escondido aqui dentro? | Procura executável embutido, cifrado com XOR, em Base64, em hexadecimal, invertido ou colado depois do fim da imagem — e **extrai** |
| O que esse script faz? | Desfaz a ofuscação **sem executar**: `-EncodedCommand`, Base64, `fromCharCode`, `[char]`, `Chr()`, concatenação |
| É perigoso? | Dá uma nota de 0 a 100 com **cada evidência explicada** e mapeada no MITRE ATT&CK |
| Como eu detecto isso amanhã? | Regras YARA e Sigma prontas e eventos ECS para o Elastic |

> [!IMPORTANT]
> **Nada é executado.** Toda a análise é estática e acontece em memória: o arquivo é lido como bytes, nunca aberto ou rodado. Os conteúdos extraídos também não são gravados em disco.

---

## ⚡ Comece em 2 minutos

> [!WARNING]
> Use uma **máquina virtual de análise** (o [REMnux](https://remnux.org) é o recomendado). Nunca analise amostras reais de malware na sua máquina pessoal. As amostras deste repositório são inertes, mas o hábito importa.

```bash
# 1. Clonar e instalar
git clone https://github.com/PaulloDS/download-triage-lab.git
cd download-triage-lab
python3 -m pip install -r requirements.txt

# 2. Gerar as amostras de laboratório (inertes)
python3 samples/gerar_amostras.py

# 3. Desmontar tudo
python3 -m desmonta scan samples/geradas

# 4. Relatório visual
python3 -m desmonta scan samples/geradas --html relatorio.html
```

Ou instale como pacote (modo editável, para as regras YARA serem encontradas):

```bash
pip install -e ".[completo]"
desmonta scan samples/geradas
```

Requer **Python 3.10+**. As dependências (`pefile`, `yara-python`, `oletools`, `pycdlib`, `py7zr`) são opcionais uma a uma: se alguma faltar, o Desmonta avisa e segue com o resto.

### O que aparece no terminal

<div align="center">
<img src="docs/assets/terminal.png" alt="Saída do desmonta scan no terminal" width="85%">
</div>

Cada bloco começa com o **veredito e a pontuação**, depois o **tipo real** do arquivo, o tamanho, a entropia e o SHA-256. Abaixo vêm os **achados**, do mais grave ao mais leve, com o peso (`+35`) e a técnica ATT&CK (`[T1036.007]`). Arquivos dentro de outros aparecem como **filhos** (`└─`), inclusive os payloads que o Desmonta extraiu sozinho, como o `[xor-0x5a@0x46].bin`.

---

## 🔬 Como funciona por dentro

```mermaid
flowchart LR
    A[📥 arquivo ou pasta] --> B[Hashes<br/>MD5 · SHA-1 · SHA-256]
    B --> C{Magic bytes<br/>tipo real}
    C -->|nome não bate| N[⚠️ disfarce<br/>dupla extensão · RTLO]
    C --> D[Analisador do formato]
    D --> D1[PE<br/>seções · imports · overlay]
    D --> D2[Office · PDF · RTF<br/>macros · JS · template]
    D --> D3[Script · LNK<br/>desofuscação]
    C --> E[Strings e IOCs]
    C --> F[🕵️ Caça a payload<br/>XOR · Base64 · carving]
    C --> G[Regras YARA]
    C --> H[Contêineres<br/>ZIP · ISO · 7z · TAR]
    F -->|extraído| A2[novo arquivo]
    H -->|cada item| A2
    A2 -.recursivo.-> B
    D1 & D2 & D3 & E & G & N --> S[Pontuação 0–100<br/>+ MITRE ATT&CK]
    S --> R[📄 Terminal · HTML · MD · JSON · NDJSON]
```

**A ideia central:** tudo o que o Desmonta tira de dentro de um arquivo — um item de ZIP, um executável decifrado de um PNG, um blob Base64 — volta para o começo da esteira como se fosse um download novo. É assim que ele encontra o `.js` dentro de um ZIP dentro de outro ZIP, ou o `.exe` dentro de uma imagem.

### Os analisadores

| Área | O que é verificado | Onde no código |
|---|---|---|
| **Identidade** | Magic bytes × extensão, dupla extensão, RTLO (`U+202E`), espaços antes da extensão, executável disfarçado | `desmonta/identify.py` |
| **Executável PE** | Arquitetura, data de compilação forjada, assinatura Authenticode, seções (entropia, permissões RWX, nomes de packer como `UPX0`), imports agrupados por comportamento (injeção, *process hollowing*, keylogger, download, persistência, roubo de credenciais, ransomware, anti-debug), overlay, recursos com outro PE, TLS callbacks, .NET, imphash | `desmonta/analyzers/pe.py` |
| **Documentos** | Macros VBA via `olevba` e auto-execução, macros XLM, *template injection*, objetos OLE, Follina (`ms-msdt`), Equation Editor (CVE-2017-11882), PDF com JavaScript/OpenAction/Launch e nomes ofuscados (`/J#61vaScript`), RTF com `\objdata` | `desmonta/analyzers/documents.py` |
| **Scripts e atalhos** | Densidade de ofuscação, `eval`, desofuscação estática em camadas, LOLBins, *download cradles*, AMSI e Defender, LNK que chama interpretador | `desmonta/analyzers/scripts.py` |
| **Escondidos** | PE embutido (*carving*), XOR de 1 byte (força bruta das 255 chaves), Base64, hexadecimal, bytes invertidos, dados depois do fim de JPEG/PNG/GIF/PDF, blocos de alta entropia | `desmonta/hidden.py` |
| **Contêineres** | ZIP (com senha, *zip slip*, *zip bomb*), TAR, GZIP, ISO, 7z — recursivo, em memória, com limites | `desmonta/containers.py` |
| **Strings** | URLs, IPs, e-mails, carteiras de criptomoeda e ~30 padrões de comportamento | `desmonta/strings_ioc.py` |
| **Reputação** | Consulta **só o hash** no VirusTotal e no MalwareBazaar | `desmonta/intel.py` |

### Como ler o veredito

| Pontos | Veredito | O que fazer |
|:---:|---|---|
| **0** | 🟢 `SEM INDÍCIOS` | Nenhum indicador. Não é garantia de limpeza: malware bem feito pode não ter indicador estático |
| **1–24** | 🔵 `BAIXO` | Sinais fracos, comuns também em software legítimo. Confira a reputação e siga |
| **25–59** | 🟡 `SUSPEITO` | Leia os achados. Sem explicação legítima → análise dinâmica |
| **60–100** | 🔴 `ALTO RISCO` | Trate como malicioso: isole, extraia IOCs, escale para resposta a incidentes |

O código de saída acompanha o veredito (`0` nada relevante, `1` suspeito, `2` alto risco), então dá para usar o Desmonta em scripts e pipelines.

---

## 🧰 Comandos

| Comando | Para quê |
|---|---|
| `desmonta scan <arquivo\|pasta> [-d]` | Triagem completa. `-d` mostra todas as evidências, IOCs e o conteúdo desofuscado |
| `desmonta scan <alvo> --html r.html --md r.md --json r.json` | Relatórios para humanos e para máquinas |
| `desmonta scan <alvo> --ndjson eventos.ndjson` | Eventos no formato Elastic Common Schema |
| `desmonta scan <alvo> --senha minhasenha` | Senha de ZIP/7z (as comuns, como `infected`, já são testadas) |
| `desmonta scan <alvo> --reputacao` | Consulta o hash no VirusTotal (`VT_API_KEY`) e no MalwareBazaar (`ABUSECH_AUTH_KEY`) |
| `desmonta watch ~/Downloads` | Vira um sensor: analisa cada download novo e gera eventos para o SIEM |
| `desmonta hex <arquivo> --offset 0x40` | Hexdump didático (offset · bytes · ASCII) |
| `desmonta xor <arquivo> --chave 0x5a --offset 0x46 -o saida.bin` | Decifra XOR com chave de 1 ou mais bytes |
| `desmonta carve <arquivo> --offset 0x1a40 -o embutido.bin` | Recorta um payload a partir de um offset |

> `desmonta` = `python3 -m desmonta`. Os comandos `xor` e `carve` gravam a saída **sem extensão executável** (`.exe` vira `.exe.desarmado`) e somente leitura, para ninguém rodar o payload sem querer.

### Receita: achar e extrair o executável escondido numa imagem

```bash
# 1. A triagem já encontra e decifra sozinha
$ python3 -m desmonta scan samples/geradas/07_wallpaper.png
[ALTO RISCO  65] samples/geradas/07_wallpaper.png
   +50  Executável cifrado com XOR de 1 byte (chave 0x5a) [T1027.013]
   +15  108032 bytes escondidos depois do fim do PNG [T1027.003]
    └─ [BAIXO  18] [xor-0x5a@0x46].bin
       Executável Windows (PE/MZ) | 108032 bytes | sha256 81a618f21cb87db9…

# 2. Veja com os próprios olhos onde a imagem termina (IEND) e o "lixo" começa
$ python3 -m desmonta hex samples/geradas/07_wallpaper.png --offset 0x40 --tamanho 0x10
00000040  4e 44 ae 42 60 82 17 00  ca 5a 59 5a 5a 5a 5e 5a  |ND.B`....ZYZZZ^Z|
#                           ↑ 17 00 é "MZ" cifrado: 0x4d XOR 0x5a = 0x17

# 3. Extraia o payload desarmado
$ python3 -m desmonta xor samples/geradas/07_wallpaper.png --chave 0x5a --offset 0x46 -o payload.exe
[+] 108032 bytes gravados em payload.exe.desarmado (primeiros bytes: 4d5a900003000000)

# 4. Prove que é o mesmo programa da amostra 02
$ sha256sum payload.exe.desarmado samples/geradas/02_fatura.pdf.exe
81a618f21cb87db9…  payload.exe.desarmado
81a618f21cb87db9…  samples/geradas/02_fatura.pdf.exe
```

**Por que funciona:** XOR transforma todo byte zero na própria chave (`0x00 XOR 0x5a = 0x5a`). Executáveis têm muitos zeros, então um PE cifrado fica cheio de `5a 5a 5a` — a chave se entrega sozinha. A apostila explica isso em detalhe no capítulo 7.

<div align="center">
<img src="docs/assets/cena-xor.jpg" alt="Bytes decifrados revelando MZ" width="49%">
<img src="docs/assets/cena-camadas.jpg" alt="Camadas do arquivo" width="49%">
</div>

---

## 📊 Relatório visual

<div align="center">
<img src="docs/assets/relatorio-html.jpg" alt="Relatório HTML do Desmonta" width="85%">
</div>

O relatório HTML é um arquivo único, sem dependências, pronto para anexar a um chamado. Tem cartões por arquivo (indentados quando um está dentro de outro), as evidências com peso e técnica ATT&CK, as camadas desofuscadas, as macros extraídas, os IOCs e a tabela de seções de cada executável. Exemplos reais em [`case-studies/saida/`](case-studies/saida/).

<div align="center">
<img src="docs/assets/cena-desofuscacao.jpg" alt="Desofuscação estática" width="49%">
<img src="docs/assets/cena-veredito.jpg" alt="Veredito com evidência" width="49%">
</div>

---

## 🧪 Laboratório com amostras inertes

`samples/gerar_amostras.py` cria 12 arquivos (13 com `--eicar`) que **imitam técnicas reais de entrega de malware**, mas não fazem nada se abertos:

- as URLs usam o domínio reservado `.invalid`, que nunca resolve;
- o "executável" é o `t64.exe`, lançador benigno que acompanha o próprio `pip`;
- os scripts só imprimem uma mensagem; o resto é texto e comentário para a triagem encontrar.

| Amostra | Técnica que imita | Tipo real | Pontos | Veredito |
|---|---|---|:---:|---|
| `01_nota_fiscal.txt` | Controle: arquivo limpo | Texto | 0 | 🟢 SEM INDÍCIOS |
| `02_fatura.pdf.exe` | Dupla extensão | PE | 53 | 🟡 SUSPEITO |
| `03_boleto.pdf` | JavaScript na abertura, nome ofuscado `/J#61vaScript` | PDF | 100 | 🔴 ALTO RISCO |
| `04_pedido.zip` | ZIP com dropper JavaScript | ZIP | 100 | 🔴 ALTO RISCO |
| `05_contrato.docx` | *Template injection* | Word | 35 | 🟡 SUSPEITO |
| `06_foto_ferias.jpg` | PowerShell disfarçado de imagem | Texto | 85 | 🔴 ALTO RISCO |
| `07_wallpaper.png` | PE cifrado com XOR colado depois da imagem | PNG | 65 | 🔴 ALTO RISCO |
| `08_dados.bin` | Controle: aleatório não é malicioso | — | 10 | 🔵 BAIXO |
| `09_entrega.zip` | ZIP dentro de ZIP | ZIP | 100 | 🔴 ALTO RISCO |
| `10_config.txt` | PE inteiro em Base64 dentro de "configuração" | Texto | 80 | 🔴 ALTO RISCO |
| `11_eicar.com` | Arquivo-teste EICAR (só com `--eicar`) | Texto | 65 | 🔴 ALTO RISCO |
| `13_curriculo.pdf.lnk` | Atalho que chama PowerShell oculto | LNK | 100 | 🔴 ALTO RISCO |
| `14_documentos.iso` | ISO com LNK (fuga do Mark-of-the-Web) | ISO | 100 | 🔴 ALTO RISCO |

Os dois controles (01 e 08) **não** disparam alarme, e os payloads extraídos de 07 e 10 têm o **mesmo SHA-256** da amostra 02. Saídas completas em [`case-studies/`](case-studies/).

> [!NOTE]
> `samples/geradas/` está no `.gitignore`: nenhuma amostra vai para o repositório. Elas são geradas na sua máquina. Para praticar com malware real, use o [MalwareBazaar](https://bazaar.abuse.ch) **dentro da VM**.

---

## 🚨 Do arquivo ao alerta no SIEM

```mermaid
flowchart LR
    U([👤 usuário baixa<br/>fatura.pdf.exe]) --> W[desmonta watch<br/>pasta Downloads]
    W --> J[(NDJSON<br/>Elastic Common Schema)]
    J --> F[Filebeat]
    F --> E[Elastic / Kibana]
    E --> A{{🔔 ALERTA<br/>risk_score ≥ 60}}
    U -. executa .-> S[Sysmon<br/>eventos 1 e 11]
    S --> E
    E --> M{{🔔 Regras Sigma<br/>execução a partir de Downloads}}
```

O Desmonta avisa que o **arquivo** é perigoso no momento do download. As regras Sigma avisam quando alguém o **executa**. As duas pontas da mesma cadeia, no mesmo painel.

```bash
# 1. Sensor na pasta de downloads
python3 -m desmonta watch ~/Downloads --ndjson /opt/desmonta/desmonta-eventos.ndjson

# 2. Filebeat envia para o Elastic (configuração pronta em windows/filebeat-desmonta.yml)
```

Consultas KQL no Kibana:

```text
event.module : "desmonta" and event.risk_score >= 60
event.module : "desmonta" and threat.technique.id : "T1027*"
event.module : "desmonta" and file.hash.sha256 : "81a618f21cb87db9076134e70388b6e9cb7c2106739011b6a51772d22cae06b7"
```

### Regras de detecção incluídas

<details>
<summary><b>21 regras YARA</b> em <code>rules/yara/</code></summary>

| Arquivo | Regras |
|---|---|
| `desmonta_scripts.yar` | `PowerShell_Download_Cradle`, `PowerShell_EncodedCommand`, `JS_VBS_Dropper_Pattern`, `LOLBin_Download_Abuse`, `AMSI_Defender_Tampering` |
| `desmonta_binarios.yar` | `PE_Empacotado_UPX`, `PE_Secao_Alta_Entropia`, `PE_Embutido_Em_Outro_Arquivo`, `PE_Em_Base64`, `PE_Invertido_Ou_Hex`, `Infostealer_Alvos_Navegador`, `Ransomware_Comportamento`, `Injecao_Processo_APIs`, `Anti_VM_Sandbox`, `EICAR_Arquivo_Teste` |
| `desmonta_documentos.yar` | `Office_Macro_AutoExec`, `Office_Template_Injection`, `PDF_Conteudo_Ativo`, `RTF_Exploit_Equation`, `LNK_Executa_Interpretador`, `HTML_Smuggling` |

Cada regra tem `meta.peso` (usado na pontuação) e `meta.mitre`. Para adicionar as suas, coloque o `.yar` na pasta ou use `--regras minha_pasta`.

```bash
yara -s -r rules/yara/desmonta_scripts.yar samples/geradas   # -s mostra onde casou
```
</details>

<details>
<summary><b>5 regras Sigma</b> em <code>rules/sigma/</code> (validadas com pySigma)</summary>

| Regra | Detecta | Log |
|---|---|---|
| `proc_creation_exec_from_downloads` | Executável rodando a partir de Downloads ou pasta temporária de extração | Sysmon 1 / 4688 |
| `proc_creation_script_host_downloads` | `wscript`/`cscript`/`mshta` abrindo arquivo de Downloads ou de dentro de ZIP | Sysmon 1 |
| `proc_creation_office_spawns_shell` | Word, Excel ou leitor de PDF criando `cmd`, PowerShell ou LOLBin | Sysmon 1 |
| `file_event_double_extension` | Gravação de arquivo com dupla extensão | Sysmon 11 |
| `desmonta_alerta_triagem` | Evento do Desmonta com risco ≥ 25 | NDJSON do Desmonta |

```bash
pip install sigma-cli && sigma plugin install elasticsearch
sigma convert -t lucene -p ecs_windows rules/sigma/proc_creation_office_spawns_shell.yml
```
</details>

<details>
<summary><b>Auditoria no próprio Windows</b> — <code>windows/Invoke-DownloadAudit.ps1</code></summary>

Complementa o Desmonta com o que só o Windows sabe responder:

- **Mark-of-the-Web**: de qual site cada arquivo veio (`HostUrl`, `ReferrerUrl` do `Zone.Identifier`);
- **Assinatura Authenticode validada** pelo sistema (não basta ter assinatura, ela precisa ser válida);
- executável **sem** marca de internet em Downloads (veio de ISO/ZIP ou a marca foi removida);
- tipo real × extensão, dupla extensão, RTLO e SHA-256.

```powershell
.\windows\Invoke-DownloadAudit.ps1
.\windows\Invoke-DownloadAudit.ps1 -Pasta D:\Suspeitos -Dias 30 -Csv auditoria.csv
.\windows\Invoke-DownloadAudit.ps1 | Where-Object Risco -ge 25 | Format-Table
```
</details>

---

## 📚 Apostila: 15 capítulos + 6 laboratórios

**[Desmontando Downloads — Engenharia Reversa e SOC na prática](docs/APOSTILA.md)** ensina do zero o que a ferramenta faz por baixo, para você saber repetir tudo à mão e saber quando a ferramenta está errada.

<div align="center">
<img src="docs/assets/diagrama-pe.png" alt="Camadas de um arquivo PE" width="70%">
</div>

| Parte | Capítulos | O que você sai sabendo |
|---|---|---|
| **Fundamentos** | 1 Laboratório seguro · 2 Bytes e magic bytes · 3 Hashes e entropia · 4 A ferramenta | Montar REMnux + FLARE-VM isolados, ler um hexdump, interpretar entropia e reputação |
| **Formatos e esconderijos** | 5 Anatomia do PE · 6 Packers e crypters · 7 XOR, Base64, esteganografia, ADS, polyglots · 8 Office, PDF, RTF, LNK, HTML smuggling · 9 Scripts ofuscados · 10 ZIP, ISO e Mark-of-the-Web | Reconhecer e extrair payloads escondidos e cifrados |
| **Análise profunda** | 11 Análise dinâmica · 12 Engenharia reversa com Ghidra e x64dbg | Detonar com segurança e ler o código desmontado |
| **SOC** | 13 IOCs, YARA, Sigma e Elastic · 14 Seis laboratórios guiados · 15 Fluxo de decisão, checklist e modelo de relatório | Transformar análise em detecção e relatório |

<div align="center">
<img src="docs/assets/fluxo-decisao.png" alt="Fluxo de decisão: triagem, análise dinâmica, engenharia reversa" width="70%">
</div>

---

## 💼 Para empresas: triagem como serviço

O Desmonta é aberto para quem quer aprender e analisar por conta própria. Para empresas que preferem **ter alguém olhando**, existe o serviço:

| | |
|---|---|
| **Como funciona** | A equipe encaminha o e-mail ou arquivo suspeito para um endereço de triagem e recebe, em poucas horas, um laudo em PDF: pode abrir ou não, e por quê |
| **O laudo** | Linguagem simples para quem recebeu o e-mail + anexo técnico para a TI |
| **Todo mês** | Relatório com os laudos emitidos e as ameaças barradas |
| **Privacidade** | Nada é executado e nenhum arquivo do cliente vai para serviços públicos; tratamento conforme a LGPD |
| **Começar** | Piloto gratuito de 30 dias |

O serviço usa o **Desmonta Pro**, a camada comercial (privada) que acrescenta laudo para cliente, triagem automática de caixa de e-mail com análise de remetente falsificado (SPF, DKIM, DMARC, Reply-To), controle por cliente e relatório mensal. Técnicos de TI e prestadores que queiram oferecer a triagem com a própria marca podem licenciar o Pro.

📩 **Contato:** paulosch14@gmail.com · [LinkedIn](https://www.linkedin.com/in/paulo-douglas)

> 🎓 **Curso em preparação:** *Desmontando Downloads*, com aulas em vídeo, malware real comentado e golpes brasileiros (boleto, NF-e, trojans bancários). A apostila continua gratuita. Para entrar na lista de pré-venda, mande uma mensagem no LinkedIn.

---

## 🗂️ Estrutura do projeto

```text
download-triage-lab/
├── desmonta/                 ← a ferramenta
│   ├── cli.py                   comandos scan · watch · hex · xor · carve
│   ├── core.py                  esteira de análise, recursão e pontuação
│   ├── identify.py              magic bytes e truques de nome
│   ├── hidden.py                caça e extração de payloads escondidos
│   ├── strings_ioc.py           strings, IOCs e padrões de comportamento
│   ├── containers.py            ZIP, TAR, GZIP, ISO, 7z em memória
│   ├── yara_scan.py             motor YARA
│   ├── intel.py                 reputação por hash
│   ├── report.py                terminal, HTML, Markdown, JSON, NDJSON (ECS)
│   └── analyzers/               pe.py · documents.py · scripts.py
├── rules/
│   ├── yara/                    21 regras
│   └── sigma/                   5 regras
├── windows/                     Invoke-DownloadAudit.ps1 · filebeat-desmonta.yml
├── samples/gerar_amostras.py    gerador de amostras INERTES
├── case-studies/                saídas reais da ferramenta
├── templates/                   modelo de relatório de análise
├── tests/                       16 testes (pytest)
├── pyproject.toml               instalação via pip (comando `desmonta`)
└── docs/
    ├── APOSTILA.md              apostila completa
    └── assets/                  imagens, GIFs e vídeo
```

---

## ✅ Testes

```bash
python3 -m pytest -q tests
```

Os 16 testes cobrem identificação por magic bytes, entropia, desofuscação de PowerShell e de concatenação, proteção contra *zip slip*, cada técnica das amostras (inclusive que o PE extraído do PNG e do Base64 tem o **mesmo hash** do original), que os controles não geram alarme e que a CLI produz os quatro formatos de relatório.

---

## ⚠️ Limites honestos

- **Análise estática não vê o que só existe em execução**: payloads baixados depois, chaves geradas na hora, código descompactado em memória. Para isso existem os capítulos 11 e 12 da apostila.
- **Falsos positivos existem**: instaladores legítimos são empacotados, sem assinatura e cheios de APIs "perigosas". Os pesos são heurísticas; a decisão é do analista.
- **Falsos negativos existem**: XOR de chave longa, AES e formatos que a ferramenta não conhece passam sem alarme.
- RAR, CAB e VHD são identificados, mas não abertos (extraia com `7z` na VM).
- O script PowerShell foi escrito para Windows 10/11 e deve ser testado no seu ambiente.

## 🔐 Segurança e ética

- Projeto **educacional e defensivo**.
- Consulte reputação **só pelo hash**: não envie arquivos de terceiros para serviços públicos.
- Amostras reais ficam compactadas com senha (`infected`) e só são abertas dentro da VM.
- Analisar malware para defender é legítimo; reaproveitar código malicioso contra terceiros é crime (Lei 12.737/2012).

## 🛣️ Próximos passos

- [ ] Abrir RAR e VHD
- [ ] Detectar XOR de chave longa por análise de frequência
- [ ] Testar as regras Sigma contra os eventos reais do laboratório Elastic
- [ ] Interface web local para o relatório

---

<div align="center">

<img src="docs/assets/cena-slam.jpg" alt="Baixou. Desmontou. Descobriu." width="60%">

**Paulo Douglas** · Engenharia Reversa + SOC

[![LinkedIn](https://img.shields.io/badge/LinkedIn-paulo--douglas-4db8ff?style=flat-square&logo=linkedin&logoColor=white)](https://www.linkedin.com/in/paulo-douglas)
[![GitHub](https://img.shields.io/badge/GitHub-PaulloDS-3ddc84?style=flat-square&logo=github&logoColor=white)](https://github.com/PaulloDS)

*Confie na evidência, não na extensão.*

Licença [MIT](LICENSE)

</div>
