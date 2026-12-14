# Apostila: Desmontando Downloads — Engenharia Reversa e SOC na prática

Paulo Douglas · dezembro de 2026

> Material didático do projeto **Desmonta / Download Triage Lab**. Todas as saídas de terminal, hashes e bytes foram gerados com a ferramenta deste repositório.

**Sumário:** [Apresentação](#apresentação) · [1 Laboratório](#capítulo-1--montando-o-laboratório-seguro) · [2 Bytes](#capítulo-2--bytes-hexadecimal-e-magic-bytes) · [3 Hashes e entropia](#capítulo-3--hashes-entropia-e-reputação) · [4 Desmonta](#capítulo-4--a-ferramenta-desmonta) · [5 PE](#capítulo-5--anatomia-de-um-executável-windows-pe) · [6 Packers](#capítulo-6--packers-crypters-e-binários-criptografados) · [7 Escondidos](#capítulo-7--malware-escondido-xor-base64-dados-anexados-esteganografia-ads-e-polyglots) · [8 Documentos](#capítulo-8--documentos-maliciosos-office-pdf-rtf-lnk-e-html-smuggling) · [9 Scripts](#capítulo-9--scripts-ofuscados-powershell-javascript-vbscript-e-bat) · [10 Contêineres](#capítulo-10--contêineres-e-mark-of-the-web-zip-iso-e-7z) · [11 Dinâmica](#capítulo-11--análise-dinâmica-observando-o-malware-rodar) · [12 Engenharia reversa](#capítulo-12--engenharia-reversa-com-ghidra-e-x64dbg) · [13 SOC](#capítulo-13--do-achado-ao-soc-iocs-yara-sigma-e-elastic) · [14 Laboratórios](#capítulo-14--laboratórios-práticos-guiados) · [15 Checklist](#capítulo-15--fluxo-de-decisão-checklist-e-modelo-de-relatório) · [Glossário](#glossário)


## Apresentação

Esta apostila ensina a responder, com evidência, uma pergunta simples: **o arquivo que eu baixei é malicioso?** Você vai aprender a desmontar qualquer download (executável, documento, script, atalho, ZIP, ISO) até os bytes, encontrar o que está escondido ou cifrado lá dentro e transformar o achado em detecção para o SOC.

O fio condutor é o **Desmonta**, a ferramenta de triagem estática que acompanha este material. Ela automatiza o trabalho repetitivo; a apostila explica o que ela faz por baixo, para que você saiba repetir tudo na mão e saiba quando a ferramenta está errada.

### Para quem é

- Quem está entrando em SOC, resposta a incidentes ou análise de malware.
- Quem já faz pentest e quer entender o lado de quem detecta.
- Pré-requisitos: Linux básico, ler um pouco de Python e saber o que é um processo. O resto é ensinado aqui.

### Como a apostila está organizada

| Parte | Capítulos | O que você sai sabendo |
| --- | --- | --- |
| Fundamentos | 1 a 4 | Montar o laboratório, ler bytes, hashes, entropia, usar o Desmonta |
| Formatos e esconderijos | 5 a 10 | Executáveis, packers, payloads cifrados e escondidos, documentos, scripts, contêineres |
| Análise profunda | 11 e 12 | Ver o malware rodar e fazer engenharia reversa do código |
| SOC | 13 a 15 | Gerar IOCs, regras YARA e Sigma, alertas no Elastic, relatório |

Cada capítulo termina com **exercícios** usando as amostras do laboratório. O capítulo 14 junta tudo em laboratórios guiados.

### Os três níveis de análise

1. **Triagem estática** (minutos): olhar o arquivo sem executá-lo. Tipo real, hashes, strings, estrutura, regras. É o que o Desmonta faz e resolve a maioria dos casos.
2. **Análise dinâmica** (dezenas de minutos): executar dentro de uma VM isolada e observar processos, arquivos, registro e rede.
3. **Engenharia reversa** (horas ou dias): ler o código desmontado para entender exatamente o que o programa faz, inclusive o que ele esconde da análise dinâmica.

Sempre nessa ordem. Cada nível é mais caro que o anterior e só se justifica quando o anterior não respondeu a pergunta.

### Regras de segurança e ética

- **Nunca** abra uma amostra suspeita na sua máquina pessoal ou de trabalho. Só na VM do capítulo 1.
- Nunca envie para serviços públicos (VirusTotal, sandboxes online) um arquivo de cliente ou da empresa sem autorização: ele pode conter dados confidenciais, e o atacante pode monitorar esses serviços. Consulte **só o hash**.
- Amostras reais de malware ficam compactadas com senha (`infected`) e com extensão alterada.
- Analisar malware para defender é legítimo; reaproveitar o código analisado para atacar terceiros é crime (no Brasil, Lei 12.737/2012).
- As amostras que acompanham o Desmonta são **inertes**: imitam técnicas reais, mas não fazem nada se abertas.

## Capítulo 1 — Montando o laboratório seguro

O laboratório tem duas máquinas virtuais numa rede isolada: uma **Linux de análise (REMnux)**, onde o Desmonta roda e onde se faz quase toda a análise estática, e uma **Windows de detonação (FLARE-VM)**, onde o malware é executado e desmontado com debugger. Nenhuma das duas fala com a internet nem com a sua rede de casa.

### Requisitos

| Item | Mínimo | Recomendado |
| --- | --- | --- |
| RAM do host | 16 GB | 32 GB |
| Disco livre | 120 GB | 250 GB SSD |
| Hipervisor | VirtualBox 7 | VMware Workstation (gratuito para uso pessoal) |
| VM REMnux | 4 GB RAM, 2 vCPU | 6 GB RAM |
| VM Windows 10/11 + FLARE-VM | 4 GB RAM, 2 vCPU, 80 GB | 8 GB RAM |

### Passo a passo

1. **REMnux**: baixe o appliance OVA em remnux.org e importe no hipervisor. Ele já traz pefile, oletools, YARA, pdfid, radare2, INetSim e dezenas de outras ferramentas.
2. **Windows**: instale um Windows 10/11 de avaliação (a Microsoft oferece imagens de 90 dias). Desative Windows Update, Defender e o envio automático de amostras **antes** de instalar o FLARE-VM.
3. **FLARE-VM**: rode o instalador do repositório mandiant/flare-vm no PowerShell como administrador. Ele instala Ghidra, x64dbg, dnSpy, PEStudio, Detect It Easy, Process Monitor, Process Hacker (System Informer), Wireshark, FakeNet-NG, Sysmon e outros.
4. **Rede**: depois das instalações, mude as duas VMs para uma rede **host-only** (ou "rede interna"). Configure o Windows para usar o IP do REMnux como gateway e DNS. Assim, todo tráfego do malware cai no INetSim, que finge ser a internet.
5. **Isolamento**: desligue pastas compartilhadas, área de transferência compartilhada e arrastar-e-soltar. Para passar arquivos, use um ZIP com senha por um servidor HTTP temporário dentro da rede host-only.
6. **Snapshots**: tire um snapshot "limpo" de cada VM. Toda análise dinâmica começa nele e termina voltando para ele. Nunca reaproveite uma VM que executou malware.

### Instalando o Desmonta no REMnux

```bash
git clone https://github.com/PaulloDS/download-triage-lab.git
cd download-triage-lab
python3 -m pip install -r requirements.txt
python3 samples/gerar_amostras.py          # gera as amostras inertes
python3 -m desmonta scan samples/geradas
```

### De onde vêm amostras reais

- **MalwareBazaar** (bazaar.abuse.ch): busca por família, tag ou hash; arquivos vêm em ZIP com senha `infected`. Exige uma chave gratuita de API para download automatizado.
- **Relatórios públicos de sandboxes** (ANY.RUN, Hybrid Analysis, Triage): úteis para comparar o seu resultado com o de outra pessoa.
- **Seu próprio SOC**: anexos de e-mail bloqueados e arquivos em quarentena são as amostras mais relevantes que existem.

Baixe amostras reais **somente dentro do REMnux** e mantenha-as compactadas até o momento da análise.

### Por que a VM precisa parecer real

Muito malware verifica se está numa VM (chaves do VirtualBox, MAC da VMware, pouca RAM, nenhum documento recente, uptime de 2 minutos) e, se estiver, simplesmente não faz nada. Por isso: dê ao Windows pelo menos 2 núcleos e 4 GB, crie alguns documentos e um histórico de navegação, e renomeie o usuário para algo comum. No capítulo 6 você vai ver essas checagens no código.

### Exercícios

- [ ] Montar as duas VMs, confirmar que o Windows não acessa `8.8.8.8` e que `ping` para o REMnux funciona.
- [ ] Rodar `inetsim` no REMnux e abrir `http://qualquercoisa.com` no Windows: a página falsa do INetSim deve aparecer.
- [ ] Tirar os snapshots limpos.

## Capítulo 2 — Bytes, hexadecimal e magic bytes

Todo arquivo é só uma sequência de bytes, e **a extensão não faz parte do conteúdo**: é um rótulo que qualquer um escolhe, inclusive o atacante. Quem diz o que o arquivo é de verdade são os primeiros bytes, chamados de *magic bytes* ou assinatura.

### Byte, hexadecimal e ASCII em 3 minutos

- Um **byte** são 8 bits e vale de 0 a 255.
- Em **hexadecimal** (base 16), cada byte vira exatamente dois dígitos de `00` a `ff`. Por isso analistas leem arquivos em hex: é compacto e cada par é um byte.
- Quando o byte está entre `0x20` e `0x7e`, ele também é um caractere **ASCII** imprimível: `0x4d` é `M`, `0x5a` é `Z`, `0x41` é `A`.
- Notação: `0x` na frente indica hexadecimal. `0x10` = 16, `0xff` = 255, `0x400` = 1024.
- **Little-endian**: no Windows/x86, números de vários bytes são gravados do byte menos significativo para o mais significativo. Os bytes `f8 00 00 00` significam o número `0x000000f8` = 248.

### Lendo um hexdump

O comando `desmonta hex` mostra o arquivo em três colunas: o **offset** (posição em hex), os **16 bytes** daquela linha e a **tradução ASCII** (ponto onde o byte não é imprimível). Este é o começo do `02_fatura.pdf.exe`:

```text
$ python3 -m desmonta hex samples/geradas/02_fatura.pdf.exe --tamanho 0x80
00000000  4d 5a 90 00 03 00 00 00  04 00 00 00 ff ff 00 00  |MZ..............|
00000010  b8 00 00 00 00 00 00 00  40 00 00 00 00 00 00 00  |........@.......|
00000020  00 00 00 00 00 00 00 00  00 00 00 00 00 00 00 00  |................|
00000030  00 00 00 00 00 00 00 00  00 00 00 00 f8 00 00 00  |................|
00000040  0e 1f ba 0e 00 b4 09 cd  21 b8 01 4c cd 21 54 68  |........!..L.!Th|
00000050  69 73 20 70 72 6f 67 72  61 6d 20 63 61 6e 6e 6f  |is program canno|
00000060  74 20 62 65 20 72 75 6e  20 69 6e 20 44 4f 53 20  |t be run in DOS |
00000070  6d 6f 64 65 2e 0d 0d 0a  24 00 00 00 00 00 00 00  |mode....$.......|
```

Três coisas saltam aos olhos, e você vai reconhecê-las em todo executável Windows pelo resto da carreira:

1. `4d 5a` = **MZ** no offset 0: assinatura de executável DOS/Windows (iniciais de Mark Zbikowski, engenheiro da Microsoft).
2. No offset `0x3c`, os 4 bytes `f8 00 00 00` (little-endian = `0xf8`) dizem onde começa o cabeçalho **PE** de verdade. Se você for até `0xf8`, vai encontrar `50 45 00 00` = `PE\0\0`.
3. A frase **"This program cannot be run in DOS mode"** é o *DOS stub*, um programinha de 1985 que só imprime essa mensagem. Ela existe em quase todo `.exe` e `.dll`. Por isso, se essa frase aparecer **no meio** de um arquivo que não é executável, há um executável escondido ali (capítulo 7).

O nome diz `.pdf.exe`, a pessoa vê `fatura.pdf` com as extensões ocultas do Windows, mas os bytes não deixam dúvida: é um programa.

### Tabela de assinaturas que você deve decorar

| Bytes iniciais (hex) | ASCII | O que é | Extensões honestas |
| --- | --- | --- | --- |
| `4D 5A` | MZ | Executável Windows (PE) | .exe .dll .scr .sys .cpl |
| `7F 45 4C 46` | .ELF | Executável Linux | (sem extensão), .so |
| `50 4B 03 04` | PK.. | ZIP e tudo que é ZIP por dentro | .zip .docx .xlsx .pptx .jar .apk |
| `D0 CF 11 E0 A1 B1 1A E1` | — | OLE / Compound File | .doc .xls .ppt .msi .msg |
| `25 50 44 46` | %PDF | PDF | .pdf |
| `7B 5C 72 74 66` | {\\rtf | RTF | .rtf (às vezes renomeado para .doc) |
| `4C 00 00 00 01 14 02 00` | L... | Atalho do Windows | .lnk |
| `52 61 72 21 1A 07` | Rar! | RAR | .rar |
| `37 7A BC AF 27 1C` | 7z.. | 7-Zip | .7z |
| `1F 8B` | — | GZIP | .gz .tgz |
| `43 44 30 30 31` no offset `0x8001` | CD001 | Imagem ISO | .iso .img |
| `89 50 4E 47` | .PNG | Imagem PNG | .png |
| `FF D8 FF` | — | Imagem JPEG | .jpg .jpeg |

Arquivos de texto (scripts `.ps1`, `.js`, `.vbs`, `.bat`, `.hta`) não têm assinatura: reconhecemos pelo conteúdo ser 95% ou mais de caracteres imprimíveis e pelo que está escrito.

### O que o Desmonta faz com isso

O módulo `identify.py` compara os primeiros bytes com essa tabela, confirma o cabeçalho PE (para não confundir um texto que começa com "MZ" com um executável) e abre o índice do ZIP para separar documento Office, JAR e APK. Depois cruza o **tipo real** com o **nome** e pontua:

| Truque | Exemplo | Peso |
| --- | --- | --- |
| Caractere RTLO (`U+202E`) invertendo o nome | `fatura‮fdp.exe` aparece como `fatura exe.pdf` | 40 |
| Dupla extensão com isca | `fatura.pdf.exe`, `curriculo.docx.lnk` | 35 |
| Executável com extensão de outra coisa | PE chamado `foto.jpg` | 30 |
| Texto/script fingindo ser imagem ou documento | PowerShell em `foto_ferias.jpg` | 20 |
| Extensão incompatível com o conteúdo | ZIP chamado `.pdf` | 15 |
| Muitos espaços antes da extensão | `nota.pdf                    .exe` | 10 |

### Exercícios

- [ ] Rode `desmonta hex` no `06_foto_ferias.jpg`. Os primeiros bytes são `FF D8 FF`? O que eles são?
- [ ] Abra o `03_boleto.pdf` em hex e localize `%PDF` e `%%EOF`.
- [ ] No REMnux, compare com `file amostra` e `xxd amostra | head`. Os resultados batem com o Desmonta?

## Capítulo 3 — Hashes, entropia e reputação

Hash identifica o arquivo, entropia mede o quanto ele parece aleatório, e reputação diz se alguém já viu aquele arquivo antes. São as três primeiras perguntas de toda triagem e custam segundos.

### Hashes: a impressão digital

Um hash criptográfico transforma qualquer arquivo num número de tamanho fixo. Mudou um único bit, o hash muda por completo. Isso serve para três coisas: identificar o arquivo em bases de inteligência, provar que a evidência não foi alterada (cadeia de custódia) e encontrar o mesmo arquivo em outras máquinas.

| Hash | Tamanho | Uso hoje |
| --- | --- | --- |
| MD5 | 32 caracteres hex | Ainda muito citado em relatórios antigos; tem colisões conhecidas, não use como prova |
| SHA-1 | 40 caracteres hex | Legado |
| **SHA-256** | 64 caracteres hex | **Padrão**: é o que você consulta e reporta |
| imphash | 32 caracteres hex | Hash da tabela de imports de um PE; agrupa variantes compiladas do mesmo código |
| ssdeep / TLSH | variável | *Fuzzy hashing*: mede o quanto dois arquivos são parecidos, mesmo com bytes diferentes |

No Linux: `sha256sum arquivo`. No Windows: `Get-FileHash arquivo -Algorithm SHA256`. O Desmonta calcula MD5, SHA-1 e SHA-256 de todo arquivo, **inclusive dos que estão dentro de ZIPs e dos payloads que ele extrai**. No laboratório 3 você vai ver o executável escondido num PNG sair com exatamente o mesmo SHA-256 do `fatura.pdf.exe`: prova de que é o mesmo programa.

### Entropia: o termômetro da bagunça

A entropia de Shannon mede, em bits por byte (de 0 a 8), o quanto os bytes de um arquivo são imprevisíveis:

```latex
H = -\sum_{i=0}^{255} p_i \log_2 p_i
```

onde *p\_i* é a proporção de vezes que o byte de valor *i* aparece. Um arquivo só de zeros tem entropia 0. Bytes perfeitamente aleatórios chegam a 8.

| Entropia | O que costuma ser | Exemplo nas amostras |
| --- | --- | --- |
| 0 a 1 | Preenchimento, zeros | ISO quase vazia: 0,35 |
| 4 a 5 | Texto e código-fonte | `01_nota_fiscal.txt`: 4,64 |
| 5 a 6,5 | Código de máquina normal | `02_fatura.pdf.exe`: 6,09 |
| acima de 7,2 | **Comprimido ou cifrado** | `08_dados.bin`: 8,00 |

Entropia alta **não é prova de malware**: todo ZIP, JPEG e MP4 tem entropia alta, porque são comprimidos. O que levanta suspeita é entropia alta **onde não deveria haver**:

- uma seção de código de um `.exe` com 7,8 (código empacotado/cifrado, cap. 6);
- um bloco de 4 KB com entropia 7,9 no meio de um documento ou de um script;
- dados com entropia alta depois do fim lógico de uma imagem (cap. 7).

Por isso o Desmonta calcula a entropia do arquivo inteiro, de cada seção de um PE e também um **perfil por blocos de 4 KB**, que mostra *onde* fica a região cifrada.

### Reputação: alguém já viu isso?

Com o SHA-256 em mãos, consulte bases públicas **pelo hash**, nunca enviando o arquivo:

```bash
export VT_API_KEY=suachave            # conta gratuita no VirusTotal
export ABUSECH_AUTH_KEY=suachave      # conta gratuita em auth.abuse.ch
python3 -m desmonta scan suspeito.exe --reputacao
```

O modo `--reputacao` consulta os N arquivos mais suspeitos (padrão 4), respeitando o limite gratuito do VirusTotal (4 consultas por minuto). Como interpretar:

- **Muitas detecções e um nome de família** (ex.: 45/72, "trojan.agenttesla"): caso praticamente resolvido; vá direto para IOCs e contenção.
- **Poucas detecções** (1 a 4): pode ser falso positivo de motores agressivos ou malware novo. Continue a análise.
- **Hash desconhecido**: **não significa limpo**. Malware moderno é recompilado ou reempacotado para cada vítima, e cada variante tem hash novo. É exatamente aqui que a análise estática faz diferença.

### Exercícios

- [ ] Calcule o SHA-256 do `02_fatura.pdf.exe` com `sha256sum` e confira com o relatório do Desmonta.
- [ ] Rode o Desmonta com `-d` no `08_dados.bin`. Por que ele dá só "BAIXO" mesmo com entropia 8,0?
- [ ] Pegue o hash de uma amostra real do MalwareBazaar e consulte no VirusTotal pelo navegador. Anote família, primeira submissão e quantos motores detectam.

## Capítulo 4 — A ferramenta Desmonta

O Desmonta lê cada arquivo como bytes, descobre o que ele é, roda os analisadores certos para aquele tipo, abre contêineres e payloads escondidos recursivamente e devolve uma **pontuação de risco de 0 a 100** com cada indício explicado e mapeado no MITRE ATT&CK. Nada é executado e nada extraído é gravado em disco: tudo acontece em memória.

### O que acontece com cada arquivo

1. **Leitura** dos bytes (até 150 MB por arquivo).
2. **Hashes** MD5, SHA-1, SHA-256 e **entropia** (cap. 3).
3. **Tipo real** pelos magic bytes e checagem do nome: dupla extensão, RTLO, extensão que não bate (cap. 2).
4. **Analisador específico**: PE (cap. 5 e 6), Office/PDF/RTF (cap. 8), script ou LNK (cap. 9).
5. **Strings e IOCs**: URLs, IPs, e-mails, carteiras de criptomoeda e 30 padrões de comportamento (download, persistência, roubo de senha, desativação do antivírus, ransomware).
6. **Caça a payload escondido**: PE embutido, XOR de 1 byte, Base64, hexadecimal, bytes invertidos, dados depois do fim da imagem (cap. 7).
7. **YARA**: todas as regras da pasta `rules/yara` (cap. 13).
8. **Recursão**: o conteúdo de ZIP, TAR, GZIP, ISO e 7z, e cada payload que o passo 6 extraiu, volta para o passo 1 como "filho" (cap. 10).
9. **Pontuação**: soma dos pesos de cada achado (limite 100); um contêiner herda a nota do pior filho.

### Comandos

| Comando | Para quê |
| --- | --- |
| `desmonta scan <arquivo ou pasta> [-d]` | Triagem completa; `-d` mostra todas as evidências, IOCs e o conteúdo desofuscado |
| `desmonta scan ... --html r.html --md r.md --json r.json` | Relatórios para humanos e para máquinas |
| `desmonta scan ... --ndjson eventos.ndjson` | Eventos no formato ECS, prontos para o Elastic |
| `desmonta scan ... --senha minhasenha` | Senha de ZIP/7z (as comuns, como `infected`, já são testadas) |
| `desmonta scan ... --reputacao` | Consulta o hash no VirusTotal e no MalwareBazaar |
| `desmonta watch ~/Downloads` | Monitora a pasta e analisa cada download novo |
| `desmonta hex <arquivo> --offset 0x40` | Hexdump didático |
| `desmonta xor <arquivo> --chave 0x5a -o saida.bin` | Decifra XOR (chave de 1 ou mais bytes) |
| `desmonta carve <arquivo> --offset 0x46 -o saida.bin` | Recorta um payload a partir de um offset |

`xor` e `carve` gravam o resultado **sem extensão executável** (um `.exe` vira `.exe.desarmado`) e somente leitura, para que ninguém execute o payload sem querer.

### Como ler o veredito

| Pontos | Veredito | O que fazer |
| --- | --- | --- |
| 0 | SEM INDÍCIOS | Nenhum indicador encontrado. Não é garantia de limpeza: um malware bem feito pode não ter indicador estático |
| 1 a 24 | BAIXO | Indicadores fracos e comuns também em software legítimo. Confira a reputação e siga |
| 25 a 59 | SUSPEITO | Leia os achados. Se não houver explicação legítima, análise dinâmica (cap. 11) |
| 60 a 100 | ALTO RISCO | Trate como malicioso até prova em contrário: isole, extraia IOCs, escale para resposta a incidentes |

O código de saída do programa acompanha o veredito (0 = nada relevante, 1 = suspeito, 2 = alto risco), o que permite usar o Desmonta em scripts e pipelines.

### Um resultado real

```text
$ python3 -m desmonta scan samples/geradas/13_curriculo.pdf.lnk
[ALTO RISCO 100] samples/geradas/13_curriculo.pdf.lnk
   Atalho do Windows (LNK) | 638 bytes | entropia 3.013 | sha256 d369acd62894b58e…
   +35  Dupla extensão: parece '.pdf', mas é '.lnk' [T1036.007]
   +30  Atalho aponta para interpretador/LOLBin em vez de um documento [T1204.002]
   +30  Regra YARA: LNK_Executa_Interpretador [T1204.002]
   +15  Argumentos com muitos espaços (escondem o comando na janela de propriedades) [T1036]
   +15  PowerShell com janela oculta [T1564.003]
   +15  Bypass da política de execução do PowerShell [T1059.001]
```

Leia de cima para baixo: o **tipo real** (LNK) contradiz o nome (PDF), o atalho não abre um documento e sim o PowerShell, escondido e com a política de execução desligada. Cada linha é uma evidência que você pode citar no relatório, com a técnica ATT&CK correspondente.

### Limites honestos da ferramenta

- **Análise estática não vê o que só existe em execução**: payloads baixados da internet depois, chaves de criptografia geradas na hora, código descompactado em memória.
- **Falsos positivos existem**: instaladores legítimos são empacotados, sem assinatura e cheios de APIs "perigosas". O peso de cada achado é uma heurística; a decisão é sua.
- **Falsos negativos existem**: XOR de chave longa, AES, ofuscação personalizada ou um formato que a ferramenta não conhece passam sem alarme. Por isso existem os capítulos 11 e 12.
- RAR e CAB não são abertos (são identificados e pontuados, mas o conteúdo precisa ser extraído com `7z` na VM).

### Exercícios

- [ ] Rode `desmonta scan samples/geradas --html relatorio.html` e abra o HTML.
- [ ] Quais amostras ficaram ALTO RISCO? Para cada uma, qual achado sozinho já justificaria a suspeita?
- [ ] Rode `echo $?` logo após um scan e explique o número.

## Capítulo 5 — Anatomia de um executável Windows (PE)

Um `.exe` ou `.dll` segue o formato **PE (Portable Executable)**: uma sequência de cabeçalhos que dizem ao Windows como carregar o programa na memória, seguida das **seções** com o código, os dados e os recursos. Saber ler esses cabeçalhos é o que permite dizer, sem executar, se o programa está empacotado, o que ele pretende fazer e se alguém mexeu nele.

![Camadas de um arquivo PE](assets/diagrama-pe.png)

O arquivo é lido de cima para baixo: os cabeçalhos dizem onde está cada seção, e o overlay fica fora de tudo o que o Windows carrega.

### Os cabeçalhos, campo a campo

| Estrutura | Campo | Por que interessa | Valor no `02_fatura.pdf.exe` |
| --- | --- | --- | --- |
| DOS header | `e_magic`, `e_lfanew` | `MZ` e onde fica o cabeçalho PE | `MZ`, `0xf8` |
| File header | `Machine` | Arquitetura | x64 |
| File header | `TimeDateStamp` | Data de compilação (pode ser forjada) | 2022-08-06 |
| File header | `Characteristics` | É DLL? É executável? | EXE |
| Optional header | `AddressOfEntryPoint` | Onde o código começa a rodar | `0x427c`, dentro de `.text` |
| Optional header | `ImageBase` | Endereço preferido na memória | `0x140000000` |
| Optional header | `Subsystem` | Janela (GUI) ou console | console |
| Data directories | Import, Resource, Security, TLS, COM | Onde estão imports, recursos, assinatura, TLS callbacks, código .NET | sem assinatura, sem .NET |

### Seções

Cada seção tem nome, tamanho no disco (*raw size*), tamanho na memória (*virtual size*) e permissões (Leitura, Escrita, eXecução). As seções do nosso executável benigno são o retrato de um programa normal:

| Seção | Perm. | Raw | Virtual | Entropia | Conteúdo típico |
| --- | --- | --- | --- | --- | --- |
| `.text` | R-X | 61 440 | 60 961 | 6,39 | Código de máquina |
| `.rdata` | R-- | 14 848 | 14 404 | 4,84 | Constantes, strings, tabela de imports |
| `.data` | RW- | 5 120 | 16 708 | 1,98 | Variáveis globais |
| `.pdata` | R-- | 3 072 | 2 880 | 4,62 | Tabelas de exceção (x64) |
| `.rsrc` | R-- | 21 504 | 21 492 | 5,48 | Ícone, manifesto, informações de versão |
| `.reloc` | R-- | 1 024 | 852 | 2,55 | Relocações |

Repare: só `.text` é executável, só `.data` é gravável, raw e virtual são parecidos e nenhuma entropia passa de 7. Guarde esse padrão. No próximo capítulo você vai ver como um executável empacotado foge dele.

**RVA x offset no arquivo**: endereços dentro do PE são *RVAs* (relativos ao `ImageBase` depois de carregado), não posições no arquivo. Para achar no hexdump o byte de um RVA: `offset = RVA − VirtualAddress da seção + PointerToRawData da seção`. Ferramentas como PEStudio e o Ghidra fazem a conta por você, mas entender a diferença evita muita confusão.

### Imports: o que o programa pede ao Windows

Um programa não fala com o hardware: ele pede ao Windows por meio de funções das DLLs do sistema (a API do Windows). A **tabela de imports** lista essas funções, e é a melhor pista estática do que o programa pretende fazer. Nenhuma API isolada é prova, mas combinações contam histórias:

| Comportamento | APIs típicas | ATT&CK |
| --- | --- | --- |
| Injeção em outro processo | `VirtualAllocEx` + `WriteProcessMemory` + `CreateRemoteThread` | T1055 |
| Process hollowing | `CreateProcess` (suspenso) + `NtUnmapViewOfSection` + `SetThreadContext` + `ResumeThread` | T1055.012 |
| Keylogger | `SetWindowsHookEx`, `GetAsyncKeyState` | T1056.001 |
| Download | `URLDownloadToFile`, `InternetOpenUrl`, `WinHttpOpen` | T1105 |
| Persistência | `RegSetValueEx` (chave Run), `CreateService` | T1547, T1543 |
| Roubo de senhas | `CryptUnprotectData` (DPAPI), `MiniDumpWriteDump` (LSASS) | T1555, T1003 |
| Ransomware | `CryptEncrypt`/`BCryptEncrypt` + `FindFirstFile`/`FindNextFile` | T1486 |
| Anti-análise | `IsDebuggerPresent`, `CheckRemoteDebuggerPresent`, `NtQueryInformationProcess` | T1622 |
| Esconder imports | Só `LoadLibrary` + `GetProcAddress` | T1027.007 |

O Desmonta pontua cada grupo e dá um peso extra quando encontra a combinação completa (por exemplo, o trio de injeção). Atenção a um falso positivo clássico: `IsDebuggerPresent` aparece em quase todo programa compilado com Visual C++, porque o próprio runtime usa. Por isso ela vale só 1 ponto.

### Outros lugares onde o PE esconde coisas

- **Recursos (`.rsrc`)**: ícones e versão, mas também qualquer blob. Um recurso grande com entropia acima de 7,5, ou que começa com `MZ`, é um payload guardado dentro do executável (padrão de *dropper*).
- **Overlay**: bytes depois do fim da última seção. O Windows não carrega o overlay, mas o programa pode ler a si mesmo e extrair o que está ali. Instaladores legítimos (NSIS, Inno Setup) usam overlay; droppers também.
- **TLS callbacks**: funções que rodam **antes** do entry point. Usadas para checar debugger antes que o analista coloque um breakpoint no início.
- **Informações de versão**: `OriginalFilename`, `CompanyName`. Um "Adobe Reader" cujo `OriginalFilename` é `stub.exe` está mentindo. Nossa amostra declara `t64.exe`, o nome real do lançador do pip, e o Desmonta avisa que o arquivo foi renomeado.
- **Assinatura Authenticode**: o diretório *Security* guarda a assinatura digital. Atenção: **ter assinatura não é o mesmo que ter assinatura válida**. Só o Windows valida a cadeia (use `Get-AuthenticodeSignature` ou o script `Invoke-DownloadAudit.ps1`). Certificados roubados também existem.
- **.NET**: se o diretório COM estiver presente, o executável é .NET e o código está em IL, quase legível. Abra no **dnSpy** ou **ILSpy** em vez do Ghidra.

### Exercícios

- [ ] Rode `desmonta scan samples/geradas/02_fatura.pdf.exe -d --json pe.json` e encontre no JSON as seções, os imports e o imphash.
- [ ] Abra o mesmo arquivo no PEStudio (FLARE-VM) e compare com o Desmonta.
- [ ] Usando a fórmula de RVA, ache no hexdump o primeiro byte do entry point `0x427c`.

## Capítulo 6 — Packers, crypters e binários criptografados

Quase todo malware de Windows que chega por download está **empacotado ou cifrado**: o código verdadeiro fica comprimido ou criptografado dentro do executável e só aparece na memória, depois que um pequeno programa de abertura (o *stub*) o restaura. Isso derruba antivírus baseado em assinatura e esconde strings e imports da análise estática. A boa notícia: o próprio disfarce deixa marcas muito visíveis.

### Packer, protector e crypter

| Tipo | O que faz | Exemplos | Usado por software legítimo? |
| --- | --- | --- | --- |
| Packer | Comprime o executável e descomprime na memória | UPX, MPRESS, ASPack | Sim, para reduzir tamanho |
| Protector | Ofusca, virtualiza o código e luta contra debugger | Themida, VMProtect, Enigma | Sim, contra pirataria (jogos, software comercial) |
| Crypter | Cifra um malware e o executa na memória, com foco em não ser detectado | vendidos como serviço em fóruns criminosos | Não |

O crypter é o que mais aparece em campanhas: o mesmo malware (um infostealer, por exemplo) recebe uma "casca" nova a cada poucos dias, com hash novo, para continuar invisível aos antivírus. Por dentro, o stub decifra o payload e o executa com *process hollowing* ou carregamento reflexivo (cap. 5, tabela de APIs).

### Como reconhecer sem executar

| Sinal | Por que acontece | O Desmonta pontua? |
| --- | --- | --- |
| Seção com entropia acima de 7,2 | O código está comprimido/cifrado | Sim (15) |
| Seção com nome de packer: `UPX0`, `UPX1`, `.vmp0`, `.themida`, `.aspack` | O packer usa nomes próprios | Sim (20) + regra YARA |
| Seção gravável **e** executável (RWX) | O stub escreve o código descomprimido e depois o executa | Sim (15) |
| Seção com raw size 0 e virtual size grande | Espaço vazio no disco que será preenchido na memória | Sim (15) |
| Menos de 10 funções importadas | O stub só precisa de `LoadLibrary`/`GetProcAddress`/`VirtualAlloc`; o resto é resolvido depois | Sim (15) |
| Entry point fora de `.text` | O ponto de início é o stub, não o programa | Sim (10) |
| Poucas strings legíveis | Estão comprimidas junto com o código | Indiretamente |
| Recurso ou overlay grande com entropia alta | O payload cifrado mora ali | Sim |

Nenhum sinal sozinho condena: um instalador legítimo comprimido com UPX dispara vários deles. O que pesa é a **soma**: empacotado + sem assinatura + chegou por e-mail com dupla extensão = muito suspeito.

No FLARE-VM, o **Detect It Easy (DIE)** identifica compilador, packer e protector por assinatura e mostra o gráfico de entropia. Use junto com o Desmonta.

### Desempacotando

1. **Packer conhecido e não modificado**: use a própria ferramenta. UPX: `upx -d amostra.exe -o desempacotado.exe`. Se falhar, o malware alterou o cabeçalho UPX de propósito (truque comum: renomear `UPX0` para outra coisa).
2. **Desempacotamento manual** (cap. 12): no x64dbg, ponha breakpoints em `VirtualAlloc`, `VirtualProtect` e `WriteProcessMemory`. Quando o stub terminar de escrever o código na memória, procure o *tail jump* (salto para longe, em geral para outra região) ou o novo `MZ` na região alocada. Faça o dump com o plugin **Scylla** e reconstrua a tabela de imports.
3. **Deixe a sandbox fazer**: ferramentas como o **PE-sieve** / **HollowsHunter** varrem os processos em execução e despejam o código injetado ou desempacotado. Excelente atalho para o cap. 11.
4. **Depois de desempacotar**, rode o Desmonta de novo no dump. Agora strings, imports e regras YARA funcionam.

### Executáveis que não são C/C++

| Sinal | O que é | Como abrir |
| --- | --- | --- |
| Diretório COM presente, imports só de `mscoree.dll` | .NET (C#, VB.NET) | dnSpy / ILSpy; se ofuscado (ConfuserEx), `de4dot` primeiro |
| Strings `PyInstaller`, `_MEIPASS`, `python3x.dll` | Python empacotado | `pyinstxtractor` e depois um decompilador de bytecode |
| Strings `Go build ID`, `runtime.main` | Go | Ghidra com scripts para Go (nomes de funções recuperáveis) |
| `AU3!EA06` | AutoIt | Extratores de script AutoIt |
| Arquivo enorme (50 a 700 MB) cheio de zeros | **Inflado de propósito** | Corte o padding: antivírus e sandboxes costumam ignorar arquivos acima de algumas dezenas de MB |

### Criptografia de strings e APIs escondidas

Mesmo depois de desempacotado, o malware moderno ainda esconde o que pode:

- **Strings cifradas**: URLs, nomes de arquivos e comandos ficam cifrados (XOR, RC4, AES) e são decifrados por uma função logo antes do uso. No Ghidra, você acha a função porque ela é chamada dezenas de vezes, sempre com um ponteiro para bytes sem sentido.
- ***Stack strings***: a string é montada byte a byte na pilha (`mov byte [rsp+0x20], 'h'`, `mov byte [rsp+0x21], 't'`...). Não aparece em nenhuma busca de strings. O FLOSS (FLARE) recupera stack strings e strings decifradas automaticamente.
- ***API hashing***: em vez de importar `VirtualAlloc`, o malware percorre as DLLs carregadas, calcula um hash (ROR13, CRC32, djb2) de cada nome e compara com uma constante como `0x91AFCA54`. Ver constantes de 32 bits comparadas em loop com nomes de exports é o sinal. Pesquise a constante: bases públicas de hashes de API resolvem a maioria.
- **Checagens anti-VM e anti-debug**: procurar processos `vmtoolsd.exe` e `VBoxService.exe`, medir tempo com `rdtsc` ou `GetTickCount`, checar a quantidade de RAM ou o nome do usuário. O Desmonta pontua as strings dessas checagens quando elas estão visíveis.

### Exercícios

- [ ] No REMnux, comprima uma cópia do `02_fatura.pdf.exe` com `upx -9` e rode o Desmonta antes e depois. Compare entropia, seções, imports e pontuação.
- [ ] Rode `upx -d` no resultado e confirme que o SHA-256 volta a ser o original (ou explique por que não volta).
- [ ] Abra os dois no Detect It Easy e compare os gráficos de entropia.

## Capítulo 7 — Malware escondido: XOR, Base64, dados anexados, esteganografia, ADS e polyglots

Um payload escondido sempre deixa uma de três pistas: **um formato dentro de outro** (um `MZ` onde não deveria haver), **uma codificação reconhecível** (Base64, hex, texto invertido) ou **uma cifra fraca que vaza a chave** (XOR). Este capítulo ensina a achar cada uma, à mão e com o Desmonta.

### XOR: a cifra preferida do malware

XOR (ou exclusivo) é a operação que o malware mais usa para cifrar payloads e strings, porque é trivial de programar e a mesma operação cifra e decifra: `(byte XOR chave) XOR chave = byte`.

O ponto fraco é que **qualquer byte zero, cifrado, vira a própria chave**: `0x00 XOR 0x5a = 0x5a`. Executáveis têm muitos zeros (preenchimento, cabeçalhos), então um PE cifrado com XOR de 1 byte fica cheio da chave repetida. Olhe o fim do PNG da amostra `07_wallpaper.png`:

```text
00000040  4e 44 ae 42 60 82 17 00  ca 5a 59 5a 5a 5a 5e 5a  |ND.B`....ZYZZZ^Z|
00000050  5a 5a a5 a5 5a 5a e2 5a  5a 5a 5a 5a 5a 5a 1a 5a  |ZZ..ZZ.ZZZZZZZ.Z|
00000060  5a 5a 5a 5a 5a 5a 5a 5a  5a 5a 5a 5a 5a 5a 5a 5a  |ZZZZZZZZZZZZZZZZ|
```

- `IEND ae 42 60 82` é o fim oficial do PNG, no offset `0x46`. Tudo depois disso não faz parte da imagem.
- Logo depois, `17 00`. Faça a conta: `0x4d XOR 0x5a = 0x17` e `0x5a XOR 0x5a = 0x00`. São as letras **MZ** cifradas.
- O mar de `5a` (`ZZZZ`) são os zeros do cabeçalho PE, cifrados com a chave `0x5a`.

Três técnicas para quebrar XOR, da mais simples à mais trabalhosa:

1. **Força bruta de 1 byte**: só existem 255 chaves. O Desmonta cifra a frase do *DOS stub* com cada uma e procura no arquivo. Se encontrar, decifra e analisa o resultado como um arquivo novo.
2. **Texto conhecido (*known plaintext*)**: se você sabe que ali começa um PE, faça XOR dos bytes cifrados com `4d 5a 90 00 03 00 00 00`: o resultado é a chave, mesmo que ela tenha vários bytes.
3. **Chave repetida**: com chave de N bytes, os zeros revelam a chave inteira repetida a cada N bytes. Procure um padrão que se repete numa região que deveria ser zerada.

Na prática, com a ferramenta:

```text
$ python3 -m desmonta scan samples/geradas/07_wallpaper.png -d
[ALTO RISCO  65] samples/geradas/07_wallpaper.png
   +50  Executável cifrado com XOR de 1 byte (chave 0x5a) [T1027.013]
   +15  108032 bytes escondidos depois do fim do PNG [T1027.003]
    └─ [BAIXO  18] [xor-0x5a@0x46].bin
       Executável Windows (PE/MZ) | 108032 bytes | sha256 81a618f21cb87db9…

$ python3 -m desmonta xor samples/geradas/07_wallpaper.png --chave 0x5a --offset 0x46 -o payload.exe
[+] 108032 bytes gravados em payload.exe.desarmado (primeiros bytes: 4d5a900003000000)

$ sha256sum payload.exe.desarmado samples/geradas/02_fatura.pdf.exe
81a618f21cb87db9...  payload.exe.desarmado
81a618f21cb87db9...  samples/geradas/02_fatura.pdf.exe
```

O executável escondido na imagem é **byte a byte** o mesmo da amostra 02. Esse é o raciocínio de um analista: extrair, calcular o hash, comparar com o que já se conhece.

XOR com chave longa, RC4 e AES não são quebrados por força bruta. Nesses casos, a chave está no código que decifra: ache a rotina no Ghidra (cap. 12) ou deixe o malware decifrar na VM e faça o dump da memória (cap. 11). O **CyberChef** é a melhor ferramenta para testar hipóteses de decodificação em camadas (Base64 → XOR → gunzip...).

### Codificações: Base64, hexadecimal e texto invertido

Codificar não é cifrar, mas basta para passar por filtros que procuram `MZ` ou `powershell`.

| Codificação | Como reconhecer | Assinatura de um PE codificado |
| --- | --- | --- |
| Base64 | Só `A–Z a–z 0–9 + /`, termina com `=` ou `==`, tamanho múltiplo de 4 | Começa com **`TVqQ`** (é `MZ\x90` em Base64). Decore |
| Base64 de UTF-16 | Muitos `A` intercalados: `JABzAD0A...` | Comum no `powershell -enc` |
| Hexadecimal | Só `0–9 a–f` em pares | `4D5A9000` |
| Invertido | Texto ao contrário | `edom SOD ni nur eb tonnac margorp sihT` |
| Gzip + Base64 | Base64 que decodifica para `1f 8b` | `H4sI` no início |

A amostra `10_config.txt` parece um arquivo de configuração, mas guarda um executável inteiro em Base64. O Desmonta encontra o bloco, decodifica, vê o `MZ`, e o PE extraído aparece como filho com o mesmo SHA-256 da amostra 02.

### Dados anexados e esteganografia

Todo formato tem um fim lógico: JPEG termina em `FF D9`, PNG em `IEND` + 4 bytes de CRC, GIF em `3B`, PDF em `%%EOF`. Visualizadores ignoram o que vem depois, então qualquer coisa pode ser colada ali (`copy /b foto.png + payload.bin foto2.png`). O Desmonta compara o fim lógico com o tamanho do arquivo e reporta os bytes excedentes, com a entropia deles.

Isso é *anexação* e não esteganografia de verdade. A **esteganografia propriamente dita** esconde os dados dentro dos próprios pixels, normalmente nos bits menos significativos (LSB) de cada cor. A imagem fica visualmente idêntica e não há bytes sobrando. Malware usa as duas coisas: a imagem é baixada de um site legítimo (sem chamar atenção), e um *loader* já instalado extrai o payload dos pixels. Para detectar LSB: `zsteg` (PNG/BMP) e `stegseek`/`steghide` (JPEG) no REMnux. O sinal estático é indireto: um programa que baixa uma imagem e depois chama `VirtualAlloc` não está montando um álbum de fotos.

### Executável embutido (carving)

Se a frase do DOS stub aparece no meio de um arquivo, procure o `MZ` até 256 bytes antes dela: ali começa um executável inteiro. O Desmonta faz esse *carving* sozinho. À mão:

```bash
grep -obUaP "This program cannot be run" arquivo   # offsets da frase
python3 -m desmonta carve arquivo --offset 0x1A40 -o embutido.exe
```

O `binwalk -e` (REMnux) faz carving de dezenas de formatos de uma vez.

### ADS: o arquivo escondido dentro de outro, no NTFS

No NTFS, um arquivo pode ter vários fluxos de dados (*Alternate Data Streams*). O fluxo principal é o que você vê; os outros não aparecem no Explorer nem no tamanho do arquivo:

```powershell
Get-Item .\nota.txt -Stream *                         # lista os fluxos
Get-Content .\nota.txt -Stream Zone.Identifier       # Mark-of-the-Web (cap. 10)
cmd /c dir /r                                         # alternativa no cmd
```

O uso legítimo mais comum é o `Zone.Identifier`, que marca arquivos baixados da internet. O malicioso é guardar um script ou executável inteiro num fluxo como `nota.txt:dados`. ADS não sobrevive a cópia para FAT32, ZIP ou Linux, por isso a análise de ADS é feita **no Windows**, com o script `Invoke-DownloadAudit.ps1` ou os comandos acima.

### Polyglots

Um *polyglot* é válido em dois formatos ao mesmo tempo: um arquivo que é PDF e ZIP, ou HTML e JavaScript, ou JPEG e JAR. Cada programa lê a parte que entende. O Desmonta mostra o tipo pela assinatura do início e, ao mesmo tempo, encontra o segundo formato pela caça a payloads (PE embutido, ZIP em Base64, dados depois do `%%EOF`). Quando um arquivo dispara achados de dois formatos diferentes, suspeite de polyglot.

### Exercícios

- [ ] Refaça a extração do `07_wallpaper.png` à mão: ache `IEND`, calcule `0x17 XOR 0x4d`, rode `desmonta xor` e compare os hashes.
- [ ] No CyberChef, monte a receita `From Base64` para o bloco do `10_config.txt` e confira se o resultado começa com `MZ`.
- [ ] Crie um arquivo com XOR de chave de 3 bytes (`desmonta xor ... --chave 0x6b6579`) a partir do `02_fatura.pdf.exe`. O Desmonta encontra? Por quê? Recupere a chave usando *known plaintext*.
- [ ] Na VM Windows, crie `echo teste > a.txt:oculto` e veja o que o Explorer, o `dir` e o `dir /r` mostram.

## Capítulo 8 — Documentos maliciosos: Office, PDF, RTF, LNK e HTML smuggling

Documento malicioso raramente é "o malware": ele é o **primeiro estágio**, que convence a vítima a clicar e então baixa ou solta o executável de verdade. A análise responde duas perguntas: *o que dispara* (macro, JavaScript, objeto, link) e *o que é chamado em seguida* (URL, comando, arquivo embutido).

### Office por dentro

| Formato | Estrutura | Onde mora a macro | Ferramentas |
| --- | --- | --- | --- |
| `.doc` `.xls` `.ppt` (97–2003) | OLE: um "sistema de arquivos" dentro do arquivo, com *storages* e *streams* | Storage `Macros/VBA` ou `_VBA_PROJECT_CUR` | `olevba`, `oledump.py` |
| `.docx` `.xlsx` `.pptx` | ZIP com XMLs | Não pode ter macro | `unzip -l`, Desmonta |
| `.docm` `.xlsm` `.pptm` | ZIP com XMLs | `vbaProject.bin` (um OLE dentro do ZIP) | `olevba` |

Um `.docx` não carrega macro, mas pode **buscar um modelo remoto que carrega** (veja *template injection* abaixo). E um arquivo chamado `.docx` pode ser um `.doc` antigo renomeado: confie nos magic bytes.

### Macros VBA

O código VBA fica comprimido dentro do OLE; o `olevba` (oletools) descomprime e mostra o código-fonte. O Desmonta usa o `olevba` quando ele está instalado e então procura:

| Sinal | Exemplos | Peso |
| --- | --- | --- |
| Execução automática | `AutoOpen`, `Document_Open`, `Workbook_Open` | 25 |
| Execução de comandos | `Shell(`, `WScript.Shell`, `Shell.Application` | 20 |
| Download | `URLDownloadToFile`, `MSXML2.XMLHTTP` | 20 |
| Chama PowerShell | `powershell` | 20 |
| Injeção de shellcode a partir da macro | `VirtualAlloc` + `RtlMoveMemory` + `CreateThread` | 35 |
| Ofuscação | `Chr(`, `StrReverse`, `Replace(` em excesso | 8 |
| Macro antiga de Excel 4.0 (XLM) | planilhas em `xl/macrosheets/` | 30 |

```bash
olevba documento.doc                  # código + tabela de palavras suspeitas
olevba --decode documento.doc         # tenta decodificar strings ofuscadas
oledump.py documento.doc              # lista streams; 'M' marca streams com macro
oledump.py -s 8 -v documento.doc      # mostra o VBA do stream 8
```

Desde 2022 o Office bloqueia macros de arquivos marcados como vindos da internet (Mark-of-the-Web). Por isso as campanhas migraram para formatos que **não recebem essa marca** ou que não usam macro: ISO, ZIP com LNK, OneNote, PDF com link e HTML smuggling. Você vai ver essa evolução nos capítulos 9 e 10.

### Template injection, objetos e exploits

- **Template injection (T1221)**: o `.docx` aponta, em `word/_rels/settings.xml.rels`, para um modelo `.dotm` hospedado fora. Ao abrir, o Word baixa o modelo, e a macro vem com ele. O arquivo enviado não tem nenhuma macro, então passa por filtros simples. Esta é a amostra `05_contrato.docx`: o Desmonta lê os `.rels`, encontra `attachedTemplate` com `TargetMode="External"` e aponta a URL (`modelos.exemplo.invalid`).
- **Objetos OLE embutidos**: um executável ou script anexado dentro do documento (`Ole10Native`, pasta `word/embeddings/`). A vítima dá dois cliques no ícone.
- **Exploits**: o documento não pede nada, ele explora uma falha. Os mais vistos em triagem: **CVE-2017-11882** (Equation Editor, em RTF e DOC; procure `Equation.3` e o CLSID `0002CE02`) e **CVE-2022-30190, "Follina"** (objeto remoto que chama `ms-msdt:`). O Desmonta pontua os dois.

### PDF por dentro

Um PDF é texto com objetos numerados (`4 0 obj ... endobj`), dicionários com chaves que começam com `/` e *streams* geralmente comprimidos. As chaves perigosas são poucas e conhecidas:

| Chave | O que faz | Peso no Desmonta |
| --- | --- | --- |
| `/JavaScript`, `/JS` | Código JavaScript | 20 / 10 |
| `/OpenAction`, `/AA` | Executa algo ao abrir / em eventos | 10 / 8 |
| `/Launch` | Tenta executar um programa externo | 35 |
| `/EmbeddedFile` | Arquivo anexado dentro do PDF | 15 |
| `/RichMedia`, `/XFA` | Flash e formulários XFA, histórico de exploits | 15 / 5 |
| `/URI` | Link. Hoje o caso mais comum é o PDF "limpo" que só tem um botão para baixar o malware | 0 (vira IOC) |

O PDF permite escrever qualquer caractere de um nome em hex: `/J#61vaScript` é `/JavaScript`. Buscas ingênuas por `/JavaScript` não encontram. O Desmonta normaliza os nomes antes de procurar e pontua a própria ofuscação. Esta é a amostra `03_boleto.pdf`:

```text
4 0 obj << /Type /Action /S /J#61vaScript /JS (app.alert\('Amostra inerte do Desmonta'\);) >> endobj
```

No REMnux: `pdfid.py` (contagem das chaves), `pdf-parser.py -s /JavaScript` (mostra os objetos) e `pdf-parser.py -o 4 -f -d saida.js` (extrai e descomprime o objeto 4). JavaScript extraído vai para o capítulo 9.

### RTF

RTF é texto (`{\rtf1 ...`), mas pode carregar objetos em `\objdata` como longas sequências hexadecimais. É o formato preferido para CVE-2017-11882, muitas vezes com extensão `.doc`. Sinais: `\objdata`, `Equation.3` (às vezes em hex, `4571756174696f6e2e33`), blocos hex de milhares de caracteres. Ferramenta: `rtfobj.py` (oletools) extrai os objetos.

### LNK: o atalho que é um comando

Um `.lnk` aponta para um alvo e passa argumentos. O truque é o alvo ser `powershell.exe` ou `cmd.exe` com um comando, e o ícone ser de PDF. O Windows nunca mostra a extensão `.lnk`, nem com "mostrar extensões" ligado. Sinais que o Desmonta procura:

- alvo é interpretador ou LOLBin (`powershell`, `cmd`, `mshta`, `wscript`, `rundll32`, `conhost`);
- dezenas de espaços antes do comando real, para ele sumir na janela de Propriedades;
- tamanho acima de 10 KB (atalho normal tem 1 a 3 KB; os grandes carregam o payload colado no fim).

No REMnux, `lnkinfo` e o `LECmd` (Eric Zimmerman) mostram alvo, argumentos, ícone e até o nome da máquina e o MAC de quem criou o atalho, ótimos para correlacionar campanhas.

### HTML smuggling e outros "documentos"

- **HTML smuggling (T1027.006)**: o anexo é um `.html`. Ele contém o ZIP ou ISO malicioso em Base64 dentro de um JavaScript, monta o arquivo no navegador com `new Blob(...)` e força o download. O proxy e o filtro de e-mail só veem um HTML. Regra `HTML_Smuggling` no YARA do Desmonta.
- **OneNote (`.one`)**: em 2023 virou o substituto da macro. Um botão "clique duas vezes para ver" esconde um `.hta`, `.bat` ou `.vbs` anexado. Procure `MZ`, `<script` ou `@echo off` dentro do arquivo.
- **`.url`, `.scf`, `.library-ms`**: atalhos de internet e de pasta que buscam arquivos em compartilhamentos remotos (e vazam o hash NTLM do usuário).
- **`.chm`**: ajuda compilada do Windows, pode executar script.

### Exercícios

- [ ] Rode `unzip -l samples/geradas/05_contrato.docx` e encontre o `.rels` com a URL externa. Compare com o relatório do Desmonta.
- [ ] Rode `pdfid.py` e `pdf-parser.py` no `03_boleto.pdf`. O `pdfid` conta `/JavaScript`? Por quê?
- [ ] Baixe do MalwareBazaar (dentro do REMnux) uma amostra com a tag `doc` ou `xls` e rode `olevba` e o Desmonta. Anote a URL de download que a macro usa.

## Capítulo 9 — Scripts ofuscados: PowerShell, JavaScript, VBScript e BAT

Script chega sempre ofuscado, mas ofuscação de script é **reversível sem executar**: tudo o que o interpretador faz para montar o comando real (decodificar Base64, juntar pedaços, converter códigos de caractere), você também pode fazer, camada por camada, até chegar ao comando e à URL.

### Quem executa o quê no Windows

| Extensão | Interpretador | Observação |
| --- | --- | --- |
| `.js` `.jse` `.vbs` `.vbe` `.wsf` | `wscript.exe` / `cscript.exe` (Windows Script Host) | Dois cliques executam. `.jse`/`.vbe` são versões "codificadas" (reversíveis) |
| `.hta` | `mshta.exe` | HTML com privilégios de programa |
| `.ps1` | `powershell.exe` | Por padrão, dois cliques **abrem no Bloco de Notas**. Por isso o PowerShell costuma ser chamado por outro arquivo (LNK, JS, macro) |
| `.bat` `.cmd` | `cmd.exe` | Ofuscação com `%variáveis%` e `^` |

O JavaScript do Windows Script Host **não é** o JavaScript do navegador: ele cria objetos COM (`WScript.Shell`, `MSXML2.XMLHTTP`, `ADODB.Stream`) e com eles executa comandos, baixa e grava arquivos.

### Técnicas de ofuscação e como desfazer

| Técnica | Como aparece | Como desfazer | Desmonta desfaz? |
| --- | --- | --- | --- |
| `-EncodedCommand` do PowerShell | `powershell -enc JABzAD0A...` | Base64 → **UTF-16LE** (não UTF-8!) | Sim |
| Base64 genérico | `"SW52b2tlLVdlYlJlcXVlc3Q="` | Base64 → texto | Sim |
| Códigos de caractere | `String.fromCharCode(112,111,119...)`, `[char]112`, `Chr(112)` | Converter cada número em letra | Sim |
| Concatenação | `"Wsc" + "ript" + ".Sh" + "ell"` | Juntar os pedaços | Sim |
| Acento grave do PowerShell | ``p`ow`er`sh`ell`` | Remover os `` ` `` | Detecta |
| Variáveis do cmd | `%COMSPEC:~-7,1%` monta letras a partir de variáveis | Resolver as variáveis, ou `echo` em vez de executar | Não |
| Inversão | `'llehsrewop'[-1..-100] -join ''` | Inverter | Parcial |
| Camadas de `eval`/`IEX` | Código que gera código | Trocar `eval` por `print`/`WScript.Echo` e rodar só a decodificação **na VM** | Detecta |

A última linha é o truque mais útil de todos: se o script termina em `IEX $x` ou `eval(x)`, troque por `Write-Output $x` ou `WScript.Echo(x)` e execute **dentro da VM**. O script decodifica a si mesmo e imprime a próxima camada em vez de executá-la. Repita até não haver mais camadas.

### O exemplo do laboratório

A amostra `04_pedido.zip` contém `nota_fiscal_2026.js`, uma imitação inerte do dropper visto em campanhas de "nota fiscal". Com `-d`, o Desmonta mostra o que desofuscou:

```text
▸ desofuscado (PowerShell -EncodedCommand (Base64 + UTF-16LE)): "Write-Host 'Amostra inerte do laboratorio Desmonta'"
▸ desofuscado (String.fromCharCode): 'powershell'
▸ desofuscado (Concatenação de strings desfeita): ... WScript.Shell ...
IOC urls: http://cdn-notas.exemplo.invalid/boleto.ps1
```

Num caso real, a primeira linha mostraria o *download cradle* do segundo estágio, e a URL seria o IOC mais valioso do incidente: bloqueie no proxy e procure no SIEM quem mais acessou.

### Os padrões que denunciam um script malicioso

- **Download cradle**: `IEX (New-Object Net.WebClient).DownloadString('http://...')`, `Invoke-WebRequest`, `Start-BitsTransfer`, `certutil -urlcache -f`, `bitsadmin /transfer`.
- **Execução escondida**: `-w hidden`, `-nop`, `-ep bypass`, `-noni`.
- **Desarmar defesas**: `AmsiScanBuffer`, `amsiInitFailed`, `Set-MpPreference -DisableRealtimeMonitoring`, `Add-MpPreference -ExclusionPath`.
- **Persistência**: `HKCU\Software\Microsoft\Windows\CurrentVersion\Run`, `schtasks /create`, pasta Inicializar.
- **Gravar e executar**: `ADODB.Stream` + `SaveToFile` + `.Run`.

Todos têm uma regra no `strings_ioc.py` ou no YARA do Desmonta.

### Do lado do SOC: o PowerShell deixa rastro

Ative no Windows (por GPO) o **Script Block Logging** (evento 4104) e o **Module Logging** (4103). O PowerShell registra o bloco de script **depois de desofuscado**, pouco antes de executá-lo. Em muitos incidentes é ali, no log, que o analista lê o comando final sem precisar desfazer camada nenhuma. Combine com o Sysmon evento 1 (linha de comando completa) e as regras Sigma do capítulo 13.

### Exercícios

- [ ] Decodifique à mão o `-enc` da amostra 13 no CyberChef (`From Base64` → `Decode text: UTF-16LE`).
- [ ] Escreva uma linha de PowerShell ofuscada com acentos graves e concatenação e veja o que o Desmonta detecta.
- [ ] Na VM Windows, ative o Script Block Logging, rode `powershell -enc` com um `Write-Host` e encontre o evento 4104 no Visualizador de Eventos.

## Capítulo 10 — Contêineres e Mark-of-the-Web: ZIP, ISO e 7z

Contêineres servem ao atacante para três coisas: **esconder o conteúdo** de filtros (senha, aninhamento), **mudar a extensão** que o filtro de e-mail vê (um `.zip` passa onde um `.exe` seria barrado) e **escapar do Mark-of-the-Web**, a marca que faz o Windows desconfiar de arquivos baixados. Por isso a triagem de um contêiner é sempre recursiva: o veredito é o do pior arquivo lá dentro.

### Mark-of-the-Web (MOTW)

Quando o navegador ou o Outlook salva um arquivo, o Windows grava um fluxo alternativo `Zone.Identifier` (cap. 7) com a origem:

```text
[ZoneTransfer]
ZoneId=3
ReferrerUrl=https://site-que-tinha-o-link.com/
HostUrl=https://cdn.exemplo.com/fatura.zip
```

`ZoneId=3` significa Internet. É essa marca que liga o SmartScreen ("O Windows protegeu o computador"), o Modo de Exibição Protegido do Office e o bloqueio de macros. Para o SOC, ela é ouro: `HostUrl` diz **de onde** o arquivo veio, mesmo dias depois. O script `Invoke-DownloadAudit.ps1` lê a marca de todos os arquivos da pasta Downloads, e o Desmonta, rodando no Windows, também a inclui no relatório.

Como os atacantes fogem da marca:

- **ISO, IMG e VHD**: por anos, os arquivos dentro de uma imagem montada não herdavam a marca. A Microsoft corrigiu isso para ISO em novembro de 2022 (CVE-2022-41091), mas a técnica segue viva contra máquinas desatualizadas e em variações (VHD, formatos de terceiros). O Desmonta pontua toda imagem de disco baixada.
- **Compactadores que não propagam a marca**: dependendo da versão e da configuração, 7-Zip e outros extratores não copiam o `Zone.Identifier` para os arquivos extraídos.
- **Arquivo criado localmente**: o HTML smuggling (cap. 8) monta o arquivo no navegador, e um dropper grava o segundo estágio direto no disco, sem marca.

Um executável em Downloads **sem** `Zone.Identifier` é, por si só, um sinal a investigar: de onde ele veio, se não foi baixado?

### ZIP

- **Senha** (`senha: 1234` no corpo do e-mail): o gateway de e-mail e o antivírus não conseguem olhar dentro. O Desmonta testa as senhas comuns (`infected`, `malware`, `1234`...) e as que você passar com `--senha`. ZIPs com cifra AES não são abertos pelo módulo padrão do Python; use `7z x -pSENHA` na VM.
- **Aninhamento**: ZIP dentro de ZIP dentro de ISO. A amostra `09_entrega.zip` tem um `pedido.zip` que tem o `.js`; o Desmonta desce até 4 níveis por padrão e mostra a árvore.
- **Path traversal** (*zip slip*): um nome como `../../AppData/Roaming/Microsoft/Windows/Start Menu/Programs/Startup/x.lnk` faz um extrator descuidado gravar fora da pasta de destino. O Desmonta não grava nada, mas pontua o nome.
- **Zip bomb**: alguns KB que viram gigabytes. Limites de tamanho por item e total protegem a análise.
- **Poucos arquivos, um executável**: um ZIP baixado com um único `.js`, `.lnk` ou `.exe` é o padrão de entrega mais comum que existe. Software legítimo costuma vir com vários arquivos, licença, documentação.

### ISO na prática

```text
[ALTO RISCO 100] samples/geradas/14_documentos.iso
   Imagem de disco ISO | 65536 bytes | entropia 0.347
   +15  Imagem ISO entregue como download: técnica clássica para driblar o Mark-of-the-Web (MOTW) [T1553.005]
   +10  Contêiner entrega 1 arquivo(s) executável(is)/script(s) [T1204.002]
   +10  Poucos arquivos e um deles executável: padrão de entrega de malware [T1566.001]
    └─ [SEM INDÍCIOS   0] LEIA.txt
    └─ [ALTO RISCO 100] Curriculo.pdf.lnk
       +35  Dupla extensão: parece '.pdf', mas é '.lnk' [T1036.007]
       +30  Atalho aponta para interpretador/LOLBin em vez de um documento [T1204.002]
```

Esta é a cadeia que dominou 2022 e 2023 (Qakbot, IcedID, Bumblebee e outros): e-mail → link ou HTML → ISO → LNK com cara de PDF → script → DLL executada com `rundll32`. Frequentemente a ISO ainda traz uma DLL e uma pasta oculta; o LNK só chama `rundll32 pasta\arquivo.dll,Funcao`.

### Outros contêineres

| Formato | Desmonta abre? | Observação |
| --- | --- | --- |
| ZIP, JAR, APK | Sim | Inclusive com senha ZipCrypto |
| TAR, GZIP | Sim |  |
| ISO | Sim (pycdlib) | IMG costuma ser ISO com outra extensão |
| 7z | Sim (py7zr) | Com senha, se você souber |
| RAR | Identifica, não abre | Extraia com `7z x` na VM e analise a pasta |
| CAB, MSI | Identifica | `7z x` abre os dois; MSI é OLE, use `msitools`/`lessmsi` |
| VHD/VHDX | Não | Monte em modo somente leitura na VM Linux |

### Exercícios

- [ ] Rode `desmonta scan samples/geradas/09_entrega.zip -d` e desenhe a árvore de arquivos no papel. Qual nível decide o veredito?
- [ ] Na VM Windows, baixe qualquer arquivo pelo navegador e leia o `Zone.Identifier` dele com `Get-Content -Stream`.
- [ ] Rode o `Invoke-DownloadAudit.ps1` na sua pasta Downloads da VM e explique os três arquivos de maior risco.

## Capítulo 11 — Análise dinâmica: observando o malware rodar

Quando a triagem estática deixa dúvida, executar o arquivo na VM isolada e **registrar tudo o que ele muda** responde rapidamente o que ele faz: quais processos cria, que arquivos grava, que chave de registro usa para sobreviver ao reinício e com quem tenta falar na rede. A regra de ouro: comece de um snapshot limpo, termine voltando para ele.

### O roteiro de uma detonação

1. **Restaure o snapshot limpo** do Windows e confirme que a rede é a host-only apontando para o REMnux.
2. **No REMnux**, suba o falso-internet: `inetsim` (HTTP, HTTPS, DNS, SMTP falsos) e o Wireshark na interface host-only. Alternativa dentro do Windows: **FakeNet-NG**.
3. **No Windows**, prepare os observadores, nesta ordem:
   1. **Regshot**: primeiro retrato do registro e do sistema de arquivos.
   2. **Process Monitor** com filtro para excluir o ruído (processos do sistema) e captura ligada.
   3. **System Informer** (antigo Process Hacker) aberto na árvore de processos.
   4. **Sysmon** já instalado com uma configuração completa (por exemplo, a do projeto SwiftOnSecurity ou a do Olaf Hartong).
4. **Copie a amostra** para a área de trabalho, renomeie para a extensão certa e execute com dois cliques, como a vítima faria.
5. **Espere e interaja**: 5 a 10 minutos, mexendo o mouse e abrindo uma pasta. Muito malware espera atividade humana ou dorme por alguns minutos antes de agir.
6. **Colete**: segundo retrato do Regshot e comparação, salve a captura do Procmon (`.PML`) e do Wireshark (`.pcap`), exporte os eventos do Sysmon.
7. **Despeje a memória** do processo suspeito antes de desligar: `pe-sieve /pid <PID>` extrai módulos injetados e código desempacotado. Rode o Desmonta nesses dumps.
8. **Restaure o snapshot.** Nunca reaproveite a VM.

### O que procurar

| Onde | O que é suspeito | Ferramenta |
| --- | --- | --- |
| Árvore de processos | `wscript` → `powershell` → `rundll32`; Word criando `cmd`; processo legítimo (`explorer`, `svchost`, `RegAsm`) criado e depois esvaziado (hollowing) | System Informer, Sysmon 1 |
| Arquivos | Executáveis e DLLs novos em `%TEMP%`, `%APPDATA%`, `%PROGRAMDATA%`, pasta Inicializar | Procmon, Sysmon 11 |
| Registro | `...\CurrentVersion\Run`, `RunOnce`, serviços novos, `Winlogon\Shell`, exclusões do Defender | Regshot, Procmon, Sysmon 13 |
| Tarefas agendadas | Tarefa nova apontando para `AppData` | `schtasks /query /fo list /v` |
| Rede | Consultas DNS para domínios recém-criados ou aleatórios, HTTP com User-Agent estranho, conexões em intervalo fixo (beacon) | Wireshark, INetSim, Sysmon 3 e 22 |
| Memória | Regiões RWX com `MZ` dentro de um processo legítimo | System Informer, PE-sieve |
| Arquivos do usuário | Extensões trocadas e nota de resgate (ransomware) | Explorer, Procmon |

Tudo o que aparecer aqui vira IOC (cap. 13): caminhos, nomes de tarefa, domínios, IPs, URLs, mutex, hashes dos arquivos soltos.

### Quando o malware não faz nada

Malware que "não faz nada" na VM geralmente percebeu que está numa VM ou que não é o alvo. As causas mais comuns e o que fazer:

| Evasão | Sinal | Contramedida |
| --- | --- | --- |
| Detecção de VM | Strings `VBox`, `vmtoolsd`, consulta ao modelo do disco | Remova as Guest Additions, ajuste o hipervisor, ou contorne no debugger (cap. 12) |
| Espera longa | `Sleep` de minutos, `ping -n 300 127.0.0.1` | Espere mais, ou encurte o `Sleep` no debugger |
| Exige interação | Só age depois de cliques ou rolagem | Interaja de verdade |
| Exige internet real | Testa um site conhecido antes de agir | O INetSim responde a tudo; conferir no pcap qual teste ele fez |
| **Exige ser brasileiro** | Checa idioma, fuso horário ou teclado pt-BR | Configure a VM em português, fuso de Brasília e teclado ABNT2 |

A última linha importa muito aqui: os trojans bancários brasileiros (famílias como Grandoreiro, Casbaneiro e Mekotio) costumam verificar se a máquina está configurada para o Brasil antes de se mostrar. Uma VM em inglês nunca vai vê-los agir.

### Sandboxes online

ANY.RUN, Hybrid Analysis, Triage e Joe Sandbox fazem tudo isso automaticamente e devolvem um relatório em minutos. São ótimas para estudo e para amostras já públicas. Para arquivos de clientes ou da sua empresa, o envio torna o arquivo **público** nas versões gratuitas: use a sua VM ou uma sandbox privada (CAPE Sandbox self-hosted).

### Exercícios

- [ ] Detone o `02_fatura.pdf.exe` (benigno) seguindo o roteiro completo, só para treinar a coleta. O que o Procmon mostra?
- [ ] Baixe uma amostra real do MalwareBazaar com a tag `AgentTesla` ou `Formbook`, rode o Desmonta primeiro e anote a previsão. Depois detone e compare a previsão com o comportamento.
- [ ] Rode o `pe-sieve` no processo suspeito e o Desmonta no dump. Os achados mudaram em relação ao arquivo original?

## Capítulo 12 — Engenharia reversa com Ghidra e x64dbg

Engenharia reversa é ler o código de máquina para saber **exatamente** o que o programa faz, inclusive o que ele não fez na sandbox. Você não precisa ler o programa inteiro: parta de uma pista da triagem (uma API, uma string, uma região cifrada) e leia só o caminho que leva até ela. O **Ghidra** lê o código parado (estático); o **x64dbg** roda o código passo a passo (dinâmico).

### O mínimo de assembly x86-64

| Conceito | O que saber |
| --- | --- |
| Registradores | `rax rbx rcx rdx rsi rdi rsp rbp r8–r15` (64 bits); `eax` é a metade baixa de `rax` |
| Chamada de função no Windows x64 | Argumentos em `rcx`, `rdx`, `r8`, `r9` (os demais na pilha); retorno em `rax` |
| Em 32 bits (x86) | Argumentos empilhados com `push`, do último para o primeiro; retorno em `eax` |
| `mov a, b` / `lea a, [b]` | Copia valor / calcula endereço |
| `call f` / `ret` | Chama / volta de função |
| `cmp a, b` / `test a, a` + `jz`, `jnz`, `je`, `jne`, `jg`... | Compara e salta condicionalmente: é aqui que ficam os "se" do programa |
| `xor eax, eax` | Zera `eax` (não é criptografia) |
| `xor byte [rcx+rax], dl` dentro de um laço | **Isso é** criptografia: XOR de um buffer com uma chave |

Com isso você já lê a maior parte do que importa. O resto, o decompilador do Ghidra traduz para um pseudo-C legível.

### Roteiro no Ghidra

1. **Crie um projeto, importe a amostra** (desempacotada, cap. 6) e aceite a análise automática com as opções padrão.
2. **Comece pelas pistas da triagem**, não pelo `main`:
   1. *Symbol Tree → Imports*: clique numa API suspeita que o Desmonta listou (`CreateRemoteThread`, `URLDownloadToFileW`, `CryptDecrypt`) e use **Show References to** (as *xrefs*). Cada referência leva a uma função que a usa.
   2. *Window → Defined Strings*: procure URLs, caminhos e comandos. As xrefs da string levam a quem a usa.
3. **Leia no decompilador** e dê nomes: tecla `L` para renomear variáveis e funções (`FUN_140001a30` vira `decifra_config`), `;` para comentar. Após meia hora renomeando, o programa começa a se explicar.
4. **Suba pela árvore de chamadas** (*Function Call Trees*) para entender em que momento a função é chamada e com quais argumentos.

### Reconhecendo uma rotina de decifração

No decompilador, uma rotina de XOR costuma ficar assim:

```c
void FUN_140001a30(byte *buf, int tamanho, byte *chave, int tam_chave)
{
  int i;
  for (i = 0; i < tamanho; i = i + 1) {
    buf[i] = buf[i] ^ chave[i % tam_chave];
  }
}
```

Pistas: um laço, um `^` (XOR), um `%` (a chave se repete) e uma função chamada muitas vezes, sempre com um ponteiro para bytes ilegíveis. Encontrada a rotina, você tem duas saídas: copiar a chave e decifrar com `desmonta xor` ou no CyberChef, ou escrever um script do Ghidra que percorra todas as chamadas e anote a string decifrada ao lado de cada uma. Constantes como `0x67452301` (MD5/SHA-1), a tabela S-box do AES ou um laço de 256 iterações inicializando um vetor (RC4) identificam algoritmos conhecidos; o plugin **FindCrypt** faz isso automaticamente.

### Roteiro no x64dbg

O debugger executa o programa sob controle: você para onde quiser e lê registradores e memória naquele instante.

| Ação | Como |
| --- | --- |
| Parar quando uma API for chamada | Linha de comando: `bp VirtualAlloc`, `bp CreateProcessW`, `bp InternetOpenUrlW` |
| Executar até o próximo breakpoint | `F9` |
| Entrar / passar por cima de uma chamada | `F7` / `F8` |
| Executar até o fim da função atual | `Ctrl+F9` |
| Ver um argumento ou buffer | Clique com o direito no registrador (`rcx`, `rdx`...) → *Follow in Dump* |
| Ver regiões de memória e permissões | Aba *Memory Map* |
| Despejar um executável da memória | Plugin **Scylla**: *IAT Autosearch* → *Get Imports* → *Dump* → *Fix Dump* |
| Esconder o debugger | Plugin **ScyllaHide** |

Dois usos clássicos:

- **Pegar o payload decifrado**: `bp VirtualAlloc`, `F9`, `Ctrl+F9` para voltar com o endereço alocado em `rax`, siga esse endereço no dump e continue até aparecer `MZ` lá. Esse é o payload na memória, já decifrado. Despeje e rode o Desmonta nele.
- **Desarmar uma checagem anti-análise**: pare no `call IsDebuggerPresent`, execute com `F8` e troque o `rax` de 1 para 0 antes do `test eax, eax`. Ou inverta o salto (`jnz` → `jz`) com *Assemble*. Funciona igual para checagens de VM e de idioma.

### .NET, scripts compilados e Android

- **.NET**: dnSpy mostra o C# quase original e permite colocar breakpoint no C#. Se os nomes forem lixo (`\u0002\u0003`), passe o `de4dot` antes.
- **Python empacotado (PyInstaller)**: `pyinstxtractor` + decompilador de bytecode devolvem o `.py`.
- **APK**: `jadx` decompila para Java. O Desmonta identifica o APK e analisa o conteúdo do ZIP.

### Exercícios

- [ ] Abra o `02_fatura.pdf.exe` no Ghidra. Ache as referências a `CreateProcessW` e descreva, com suas palavras, quando o lançador cria um processo.
- [ ] No x64dbg, coloque `bp CreateProcessW`, execute e leia o segundo argumento (`rdx`, a linha de comando) no dump.
- [ ] Escreva em C um programa de 10 linhas que decifra um buffer com XOR, compile no FLARE-VM e encontre o laço no decompilador do Ghidra.

## Capítulo 13 — Do achado ao SOC: IOCs, YARA, Sigma e Elastic

A análise só protege alguém quando vira **detecção**: indicadores para bloquear e caçar, regras YARA para achar o arquivo em outras máquinas e regras Sigma para pegar o comportamento nos logs. Este capítulo fecha o ciclo e liga o Desmonta ao SIEM.

### IOCs e a pirâmide da dor

Nem todo indicador vale o mesmo. A "pirâmide da dor" (David Bianco) ordena os indicadores pelo trabalho que o atacante tem para trocá-los:

| Nível | Exemplo nesta apostila | Custo para o atacante trocar |
| --- | --- | --- |
| Hash | SHA-256 do executável | Trivial: recompilar ou reempacotar |
| IP | IP do servidor de download | Fácil |
| Domínio | `cdn-notas.exemplo.invalid` | Simples |
| Artefatos de rede e de host | User-Agent, caminho `AppData\...\x.exe`, nome da tarefa agendada, mutex | Chato |
| Ferramentas | O crypter, o loader específico | Caro |
| TTPs (comportamento) | LNK chamando PowerShell oculto; Word criando `cmd` | Muito caro: exige mudar o jeito de atacar |

Reporte os IOCs da base (hash, IP, domínio) para bloqueio imediato, mas invista as **regras** no topo: comportamento.

### YARA: reconhecer o arquivo

YARA descreve padrões em bytes e responde "este arquivo corresponde?". Anatomia de uma regra do Desmonta:

```text
rule PowerShell_Download_Cradle
{
    meta:
        descricao = "PowerShell que baixa e executa conteúdo da internet"
        mitre = "T1059.001"
        peso = 30                      // usado pela pontuação do Desmonta
    strings:
        $ps = "powershell" nocase
        $d1 = "DownloadString" nocase
        $d3 = "Invoke-WebRequest" nocase
        $x1 = "IEX" nocase fullword
    condition:
        filesize < 5MB and $ps and any of ($d*) and any of ($x*)
}
```

Boas práticas:

- **Combine** strings: uma string isolada (`powershell`) dá falso positivo em todo lugar; a combinação é o que caracteriza.
- **Ancore no formato**: `uint16(0) == 0x5A4D` (começa com MZ), `uint32(0) == 0x46445025` (`%PDF`).
- **Use `wide ascii`** para strings que podem estar em UTF-16 dentro de executáveis.
- **Use os módulos** `pe` e `math` para imports e entropia de seção (veja `desmonta_binarios.yar`).
- **Teste contra arquivos limpos** antes de publicar: `yara -r regra.yar C:\Windows\System32` não deve encontrar nada.

```bash
yara -s -r rules/yara/desmonta_scripts.yar samples/geradas    # -s mostra onde casou
```

O Desmonta carrega automaticamente tudo o que estiver em `rules/yara/`. Para usar as suas regras: coloque o `.yar` na pasta ou passe `--regras minha_pasta`. Os campos `peso` e `mitre` do `meta` entram no relatório.

### Sigma: reconhecer o comportamento nos logs

Sigma é o "YARA dos logs": uma regra em YAML, independente de produto, que depois é convertida para a linguagem do seu SIEM (KQL/Lucene/EQL no Elastic, SPL no Splunk, regra do Wazuh...). A pasta `rules/sigma` traz cinco regras ligadas a este laboratório:

| Regra | Detecta | Fonte de log |
| --- | --- | --- |
| `proc_creation_exec_from_downloads` | Executável rodando a partir de Downloads ou de pasta temporária de extração | Sysmon 1 / evento 4688 |
| `proc_creation_script_host_downloads` | `wscript`/`cscript`/`mshta` abrindo arquivo de Downloads ou de dentro de ZIP | Sysmon 1 |
| `proc_creation_office_spawns_shell` | Word, Excel ou leitor de PDF criando `cmd`, PowerShell ou LOLBin | Sysmon 1 |
| `file_event_double_extension` | Gravação de arquivo com dupla extensão | Sysmon 11 |
| `desmonta_alerta_triagem` | Evento do Desmonta com risco ≥ 25 | NDJSON do Desmonta |

Conversão com o `sigma-cli`:

```bash
pip install sigma-cli
sigma plugin install elasticsearch
sigma convert -t lucene -p ecs_windows rules/sigma/proc_creation_office_spawns_shell.yml
```

### Desmonta no SIEM

O modo `watch` transforma o Desmonta num sensor: ele vigia uma pasta (por exemplo, a Downloads de cada estação, ou a pasta de quarentena do gateway de e-mail), analisa cada arquivo novo e grava um evento por arquivo em NDJSON com campos do **Elastic Common Schema** (`file.hash.sha256`, `event.risk_score`, `threat.technique.id`...).

```bash
python3 -m desmonta watch C:\Users\analista\Downloads --ndjson C:\desmonta\desmonta-eventos.ndjson
```

O arquivo `windows/filebeat-desmonta.yml` envia esses eventos para o Elastic. No Kibana:

```text
event.module : "desmonta" and event.risk_score >= 60
event.module : "desmonta" and threat.technique.id : "T1027*"
event.module : "desmonta" and file.hash.sha256 : "81a618f21cb87db90761..."
```

Crie uma regra de detecção no Elastic Security com a primeira consulta e você terá um alerta toda vez que alguém baixar algo de alto risco. Combine com as regras Sigma: o Desmonta avisa que o **arquivo** é perigoso no momento do download; o Sysmon avisa quando alguém o **executa**. As duas pontas da mesma cadeia, no mesmo painel. Este módulo encaixa direto no laboratório de threat hunting com Elastic Stack e Sysmon.

### Mapeamento MITRE ATT&CK

Cada achado do Desmonta já vem com a técnica ATT&CK. No relatório JSON, agrupe as técnicas do incidente e monte a camada no **ATT&CK Navigator**: é a forma mais rápida de mostrar à liderança o que o atacante fez e onde a defesa falhou ou funcionou.

### Exercícios

- [ ] Escreva uma regra YARA que detecte o `07_wallpaper.png` sem depender do hash (dica: `IEND` seguido de `17 00`). Teste com `yara -s`.
- [ ] Converta as cinco regras Sigma para Lucene e importe uma no Elastic.
- [ ] Rode o `desmonta watch` na VM, ligue o Filebeat e copie as amostras para a pasta. Monte uma visualização no Kibana com os vereditos por hora.

## Capítulo 14 — Laboratórios práticos guiados

Os seis laboratórios usam as 13 amostras inertes geradas por `samples/gerar_amostras.py`. Cada uma imita uma técnica real de entrega de malware, mas não faz nada se aberta: URLs usam o domínio reservado `.invalid` (nunca resolve), o "executável" é o lançador benigno `t64.exe` que acompanha o pip, e os scripts só imprimem uma mensagem. Faça os laboratórios no REMnux.

```bash
python3 samples/gerar_amostras.py            # cria samples/geradas/
python3 samples/gerar_amostras.py --eicar    # inclui o arquivo de teste EICAR (o antivírus do host vai reclamar)
```

### Gabarito geral da triagem

| Amostra | Tipo real | Pontos | Veredito | Técnica que ela imita |
| --- | --- | --- | --- | --- |
| `01_nota_fiscal.txt` | Texto | 0 | SEM INDÍCIOS | Controle: arquivo limpo |
| `02_fatura.pdf.exe` | PE | 53 | SUSPEITO | Dupla extensão (o programa em si é benigno) |
| `03_boleto.pdf` | PDF | 100 | ALTO RISCO | JavaScript na abertura, nome ofuscado com `#61` |
| `04_pedido.zip` | ZIP | 100 | ALTO RISCO | ZIP com dropper JavaScript |
| `05_contrato.docx` | Word | 35 | SUSPEITO | Template injection |
| `06_foto_ferias.jpg` | Texto | 85 | ALTO RISCO | PowerShell disfarçado de imagem |
| `07_wallpaper.png` | PNG | 65 | ALTO RISCO | PE cifrado com XOR anexado a uma imagem |
| `08_dados.bin` | Desconhecido | 10 | BAIXO | Controle: aleatório não é malicioso |
| `09_entrega.zip` | ZIP | 100 | ALTO RISCO | ZIP dentro de ZIP |
| `10_config.txt` | Texto | 80 | ALTO RISCO | PE em Base64 dentro de "configuração" |
| `11_eicar.com` | Texto | 65 | ALTO RISCO | Arquivo de teste de antivírus |
| `13_curriculo.pdf.lnk` | LNK | 100 | ALTO RISCO | Atalho que chama PowerShell oculto |
| `14_documentos.iso` | ISO | 100 | ALTO RISCO | ISO com LNK (fuga do MOTW) |

### Lab 1 — Primeira triagem (30 min)

**Objetivo**: ler um relatório e justificar cada veredito.

1. `python3 -m desmonta scan samples/geradas --html lab1.html`
2. Para cada amostra ALTO RISCO, escreva **uma frase** com o achado que, sozinho, já justificaria a suspeita.
3. Explique por que `08_dados.bin` tem entropia 8,0 e mesmo assim não é suspeito, e por que `02_fatura.pdf.exe` é suspeito mesmo sendo um programa benigno.

**Gabarito resumido**: aleatório sem formato, sem origem e sem código não executa nada; um `.pdf.exe` é suspeito pela intenção de enganar, independentemente do que o programa faz. Triagem julga o **contexto**, não só o código.

### Lab 2 — O que a extensão esconde (20 min)

**Amostras**: 02, 06, 13. **Objetivo**: provar o tipo real pelos bytes.

1. `desmonta hex` nas três. Anote os 4 primeiros bytes e consulte a tabela do cap. 2.
2. No Windows da VM, deixe as extensões ocultas (padrão) e veja como cada nome aparece no Explorer.
3. Rode o `Invoke-DownloadAudit.ps1` na pasta e compare os motivos com o Desmonta.

### Lab 3 — Caça ao payload cifrado (40 min)

**Amostras**: 07 e 10. **Objetivo**: extrair o executável escondido e provar que é o mesmo da amostra 02.

1. Encontre `IEND` no hexdump do PNG e explique, com a conta do XOR, por que `17 00` é `MZ`.
2. `desmonta xor 07_wallpaper.png --chave 0x5a --offset 0x46 -o payload.exe`
3. `sha256sum payload.exe.desarmado 02_fatura.pdf.exe` — os hashes devem ser iguais.
4. Faça o mesmo com o `10_config.txt` usando o CyberChef (`From Base64`) em vez da ferramenta.
5. **Desafio**: gere sua própria variante com chave de 3 bytes e recupere a chave por *known plaintext*.

### Lab 4 — Desofuscando a cadeia de infecção (40 min)

**Amostras**: 09, 13, 14. **Objetivo**: reconstruir a cadeia completa até o comando final.

1. `desmonta scan 09_entrega.zip -d` e desenhe a árvore: ZIP → ZIP → JS.
2. Leia as camadas desofuscadas e escreva o comando final que o script tentaria executar.
3. No `13_curriculo.pdf.lnk`, extraia o `-enc` e decodifique à mão (Base64 → UTF-16LE).
4. Liste os IOCs (URLs, nomes de arquivo) em formato de tabela para o relatório.

### Lab 5 — Documentos (30 min)

**Amostras**: 03 e 05. **Objetivo**: usar as ferramentas clássicas e comparar com o Desmonta.

1. `pdfid.py 03_boleto.pdf` e `pdf-parser.py -o 4 03_boleto.pdf`. O `pdfid` encontra o JavaScript ofuscado?
2. `unzip -o 05_contrato.docx -d contrato/` e `cat contrato/word/_rels/settings.xml.rels`.
3. Escreva o que aconteceria ao abrir cada documento numa máquina real, passo a passo.

### Lab 6 — Do arquivo ao alerta (60 min)

**Objetivo**: ver o mesmo arquivo como evento no SIEM.

1. No Windows da VM: `python -m desmonta watch C:\Users\<você>\Downloads --ndjson C:\desmonta\desmonta-eventos.ndjson`.
2. Configure o Filebeat com `windows/filebeat-desmonta.yml` apontando para o seu Elastic.
3. Copie as amostras para Downloads, uma por vez.
4. No Kibana, consulte `event.module : "desmonta" and event.risk_score >= 60` e crie uma regra de detecção.
5. Converta a regra Sigma `proc_creation_script_host_downloads.yml` e confirme que ela casaria com a execução do JS (o Sysmon registra a linha de comando do `wscript.exe`).

### Próximo nível: amostras reais

Quando os seis laboratórios estiverem confortáveis, repita o Lab 1 e o Lab 3 com amostras reais do MalwareBazaar **dentro do REMnux**. Famílias boas para começar, por terem muitos relatórios públicos para conferir: AgentTesla (.NET, fácil de decompilar), Formbook, Remcos, e trojans bancários brasileiros. Escreva o relatório do cap. 15 para cada uma e publique (sem a amostra) no GitHub: é o melhor portfólio que existe para vagas de SOC.

## Capítulo 15 — Fluxo de decisão, checklist e modelo de relatório

Todo o conteúdo da apostila cabe num fluxo: triagem estática primeiro, e cada nível seguinte só quando o anterior não respondeu. Na maioria dos casos de SOC, a decisão sai nos primeiros 15 minutos.

![Fluxo de decisão](assets/fluxo-decisao.png)

Alto risco vai direto para incidente; só o que fica em dúvida desce para a análise dinâmica e, se ainda não houver resposta, para a engenharia reversa.

### Checklist de triagem

**Antes de tocar no arquivo**

- [ ] Registrar origem: quem recebeu, por onde (e-mail, navegador, USB), quando, `HostUrl` do Mark-of-the-Web.
- [ ] Copiar para o laboratório dentro de um ZIP com senha. Nunca abrir na estação do usuário.
- [ ] Calcular o SHA-256 e registrar (cadeia de custódia).

**Triagem estática (Desmonta)**

- [ ] Tipo real x extensão; dupla extensão; RTLO.
- [ ] Reputação do hash (VirusTotal, MalwareBazaar). Hash desconhecido não é limpo.
- [ ] Contêineres abertos até o último nível; senha testada.
- [ ] Executável: assinatura **validada no Windows**, seções, entropia, imports, overlay, recursos.
- [ ] Documento: macro, template remoto, objetos, JavaScript, links.
- [ ] Script/LNK: todas as camadas desofuscadas; comando final anotado.
- [ ] Payloads escondidos extraídos e analisados (XOR, Base64, anexado, embutido).
- [ ] IOCs coletados: hashes, URLs, domínios, IPs, caminhos, nomes de tarefa.

**Decisão**

- [ ] Veredito com justificativa em uma frase.
- [ ] Se SUSPEITO sem explicação legítima: análise dinâmica.
- [ ] Se malicioso: bloquear IOCs, caçar o hash e os IOCs em todo o ambiente, isolar máquinas que executaram, abrir incidente.

**Fechamento**

- [ ] Regra YARA e/ou Sigma nova, se a técnica não era detectada.
- [ ] Relatório no modelo abaixo.
- [ ] Snapshot da VM restaurado.

### Modelo de relatório de análise

O mesmo modelo está em `templates/relatorio-analise.md` no repositório. Use o JSON e o Markdown do Desmonta para preencher as seções 3 e 4.

```markdown
# Relatório de análise — <nome do arquivo>

## 1. Resumo executivo
Veredito: MALICIOSO | SUSPEITO | BENIGNO
Em uma frase: o que é, o que faz, qual o risco e o que já foi feito.

## 2. Origem e contexto
Quem recebeu, canal, data/hora, URL de origem (Mark-of-the-Web), quantos usuários receberam.

## 3. Identificação
| Campo | Valor |
|---|---|
| Nome | |
| Tipo real | |
| Tamanho | |
| SHA-256 | |
| Reputação | VT x/y, família |

## 4. Análise
### 4.1 Estática (Desmonta + ferramentas)
### 4.2 Dinâmica (se feita)
### 4.3 Engenharia reversa (se feita)
Cadeia de execução em passos numerados.

## 5. IOCs
| Tipo | Valor | Contexto |
|---|---|---|

## 6. MITRE ATT&CK
| Técnica | Evidência |
|---|---|

## 7. Detecção e resposta
Regras criadas (YARA/Sigma), bloqueios aplicados, máquinas afetadas, recomendações.
```

Escreva o resumo executivo por último e para quem não é técnico: o gestor lê só aquela frase.

## Glossário

| Termo | Significado |
| --- | --- |
| ADS | *Alternate Data Stream*: fluxo de dados extra de um arquivo NTFS, invisível no Explorer |
| API hashing | Resolver funções do Windows comparando hashes dos nomes, para não listá-las nos imports |
| C2 | Servidor de comando e controle do atacante |
| Carving | Recortar um arquivo embutido dentro de outro a partir da assinatura |
| Crypter | Ferramenta que cifra um malware e o executa na memória para escapar do antivírus |
| Download cradle | Uma linha de comando que baixa e executa o próximo estágio |
| Dropper / loader | Primeiro estágio que solta (dropper) ou baixa e carrega (loader) o malware principal |
| ECS | *Elastic Common Schema*: nomes de campos padronizados do Elastic |
| Entropia | Medida de aleatoriedade de 0 a 8 bits por byte |
| Entry point | Endereço onde o executável começa a rodar |
| IAT | *Import Address Table*: tabela de funções externas que o PE usa |
| imphash | Hash da tabela de imports; agrupa variantes |
| IOC | Indicador de comprometimento: hash, IP, domínio, caminho... |
| LOLBin | Binário legítimo do Windows usado pelo atacante (`certutil`, `mshta`, `rundll32`) |
| Magic bytes | Assinatura nos primeiros bytes que identifica o formato |
| MOTW | *Mark-of-the-Web*: `Zone.Identifier` que marca arquivos vindos da internet |
| Overlay | Dados depois da última seção de um PE |
| Packer | Compressor de executável que descomprime na memória |
| PE | *Portable Executable*: formato de `.exe` e `.dll` |
| Polyglot | Arquivo válido em dois formatos ao mesmo tempo |
| Process hollowing | Criar um processo legítimo suspenso, esvaziar e colocar o código malicioso no lugar |
| RTLO | Caractere Unicode `U+202E` que inverte a direção do texto num nome de arquivo |
| RVA | Endereço relativo ao início da imagem carregada na memória |
| Sigma | Formato genérico de regra de detecção para logs |
| Stack string | String montada caractere a caractere na pilha para não aparecer em buscas |
| Stub | Pequeno código que prepara e executa o payload |
| TLS callback | Função executada antes do entry point |
| TTP | Táticas, técnicas e procedimentos: o comportamento do atacante |
| XOR | Operação bit a bit usada como cifra simples |
| YARA | Linguagem de regras para reconhecer arquivos por padrões de bytes |

## Referências e ferramentas

**Ambientes**: REMnux (remnux.org) · FLARE-VM (github.com/mandiant/flare-vm) · INetSim · FakeNet-NG.

**Análise estática**: pefile · PEStudio · Detect It Easy · FLOSS · CyberChef · binwalk · oletools (`olevba`, `rtfobj`) · oledump.py, pdfid.py e pdf-parser.py (Didier Stevens) · LECmd (Eric Zimmerman).

**Dinâmica**: Sysinternals Process Monitor e Sysmon · System Informer · Regshot · Wireshark · PE-sieve / HollowsHunter · CAPE Sandbox.

**Engenharia reversa**: Ghidra (NSA) · x64dbg com Scylla e ScyllaHide · dnSpy / ILSpy · de4dot · jadx.

**Detecção e inteligência**: YARA (VirusTotal) · Sigma e sigma-cli (SigmaHQ) · MITRE ATT&CK e ATT&CK Navigator · VirusTotal · MalwareBazaar (abuse.ch) · Elastic Security.

**Leitura recomendada**: *Practical Malware Analysis* (Sikorski e Honig), o clássico para aprofundar os capítulos 5, 6 e 12 · a documentação oficial do formato PE (Microsoft Learn, "PE Format") · os blogs de pesquisa de threat intelligence que publicam análises de famílias brasileiras.

**Projeto**: código-fonte do Desmonta, regras e amostras no repositório `download-triage-lab`.
