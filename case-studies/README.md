# Estudo de caso — triagem das 13 amostras do laboratório

Saídas reais do Desmonta sobre `samples/geradas` (gerado com `--eicar`):

| Arquivo | Conteúdo |
|---|---|
| `saida/terminal.txt` | Resumo como aparece no terminal |
| `saida/terminal-detalhado.txt` | Mesma análise com `-d`: evidências, IOCs e camadas desofuscadas |
| `saida/relatorio.html` | Relatório visual |
| `saida/relatorio.md` | Relatório em Markdown |
| `saida/relatorio.json` | Tudo, para automação |
| `saida/eventos.ndjson` | Eventos ECS para o Elastic |

## Resultado

| Amostra | Tipo real | Pontos | Veredito | Técnica imitada |
|---|---|---|---|---|
| 01_nota_fiscal.txt | Texto | 0 | SEM INDÍCIOS | Controle (limpo) |
| 02_fatura.pdf.exe | PE | 53 | SUSPEITO | Dupla extensão |
| 03_boleto.pdf | PDF | 100 | ALTO RISCO | JavaScript + OpenAction, nome `/J#61vaScript` |
| 04_pedido.zip | ZIP | 100 | ALTO RISCO | Dropper JavaScript |
| 05_contrato.docx | Word | 35 | SUSPEITO | Template injection |
| 06_foto_ferias.jpg | Texto | 85 | ALTO RISCO | PowerShell disfarçado de imagem |
| 07_wallpaper.png | PNG | 65 | ALTO RISCO | PE cifrado (XOR 0x5a) anexado à imagem |
| 08_dados.bin | Desconhecido | 10 | BAIXO | Controle (aleatório) |
| 09_entrega.zip | ZIP | 100 | ALTO RISCO | ZIP aninhado |
| 10_config.txt | Texto | 80 | ALTO RISCO | PE em Base64 |
| 11_eicar.com | Texto | 65 | ALTO RISCO | Arquivo de teste EICAR |
| 13_curriculo.pdf.lnk | LNK | 100 | ALTO RISCO | Atalho → PowerShell oculto |
| 14_documentos.iso | ISO | 100 | ALTO RISCO | ISO com LNK (fuga do MOTW) |

Os dois controles (01 e 08) não geram alarme, e os payloads extraídos de 07 e 10 têm o mesmo SHA-256 da amostra 02.
