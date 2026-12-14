<#
.SYNOPSIS
    Auditoria rápida da pasta Downloads (ou qualquer pasta) no próprio Windows.

.DESCRIPTION
    Complementa o Desmonta com o que só o Windows sabe responder:
      * Mark-of-the-Web (ADS Zone.Identifier): de qual site o arquivo veio (HostUrl/ReferrerUrl)
      * Assinatura Authenticode VALIDADA pelo sistema (não só "existe assinatura")
      * Tipo real pelos magic bytes x extensão, dupla extensão e RTLO
      * SHA-256 para consulta de reputação
    Nada é executado. Somente leitura.

.EXAMPLE
    .\Invoke-DownloadAudit.ps1
    .\Invoke-DownloadAudit.ps1 -Pasta D:\Suspeitos -Dias 30 -Csv auditoria.csv
    .\Invoke-DownloadAudit.ps1 | Where-Object Risco -ge 25 | Format-Table
#>
[CmdletBinding()]
param(
    [string]$Pasta = (Join-Path $env:USERPROFILE 'Downloads'),
    [int]$Dias = 0,
    [string]$Csv
)

$Executaveis = '.exe','.scr','.com','.pif','.bat','.cmd','.vbs','.vbe','.js','.jse','.wsf','.hta',
               '.ps1','.msi','.lnk','.cpl','.jar','.iso','.img','.vhd','.vhdx','.one','.xll','.appx','.msix'
$Iscas = '.pdf','.doc','.docx','.xls','.xlsx','.jpg','.jpeg','.png','.txt','.mp4','.zip','.rar'

function Get-TipoReal([string]$Caminho) {
    try {
        $fs = [System.IO.File]::OpenRead($Caminho)
        $buf = New-Object byte[] 8
        [void]$fs.Read($buf, 0, 8)
        $fs.Close()
    } catch { return 'ilegível' }
    $hex = ($buf | ForEach-Object { $_.ToString('X2') }) -join ''
    switch -Regex ($hex) {
        '^4D5A'             { 'PE (executável)'; break }
        '^504B0304'         { 'ZIP/OOXML'; break }
        '^D0CF11E0A1B11AE1' { 'OLE (Office antigo/MSI)'; break }
        '^25504446'         { 'PDF'; break }
        '^4C000000'         { 'LNK (atalho)'; break }
        '^7F454C46'         { 'ELF'; break }
        '^526172211A07'     { 'RAR'; break }
        '^377ABCAF271C'     { '7z'; break }
        '^89504E47'         { 'PNG'; break }
        '^FFD8FF'           { 'JPEG'; break }
        default             { 'outro/texto' }
    }
}

function Get-Motw([string]$Caminho) {
    $zona = Get-Content -LiteralPath $Caminho -Stream Zone.Identifier -ErrorAction SilentlyContinue
    if (-not $zona) { return $null }
    $obj = @{}
    foreach ($l in $zona) { if ($l -match '^(\w+)=(.*)$') { $obj[$Matches[1]] = $Matches[2] } }
    [pscustomobject]$obj
}

$arquivos = Get-ChildItem -LiteralPath $Pasta -File -Recurse -Force -ErrorAction SilentlyContinue
if ($Dias -gt 0) { $arquivos = $arquivos | Where-Object LastWriteTime -ge (Get-Date).AddDays(-$Dias) }

$resultado = foreach ($f in $arquivos) {
    $risco = 0
    $motivos = New-Object System.Collections.Generic.List[string]
    $ext = $f.Extension.ToLower()
    $tipo = Get-TipoReal $f.FullName

    # Truques de nome
    if ($f.Name -match "[\u202E\u200E\u200F\u202A-\u202D]") { $risco += 40; $motivos.Add('RTLO/Unicode invisível no nome') }
    $partes = $f.Name.ToLower().Split('.')
    if ($partes.Count -ge 3 -and ($Iscas -contains ('.' + $partes[-2].Trim())) -and ($Executaveis -contains $ext)) {
        $risco += 35; $motivos.Add("dupla extensão (.$($partes[-2]).$($partes[-1]))")
    }
    if ($tipo -eq 'PE (executável)' -and $ext -notin '.exe','.dll','.scr','.sys','.com','.cpl','.ocx') {
        $risco += 30; $motivos.Add("executável disfarçado de '$ext'")
    }

    # Assinatura validada pelo Windows
    $assinatura = '-'
    if ($tipo -eq 'PE (executável)' -or $ext -in '.ps1','.msi','.js','.vbs') {
        $sig = Get-AuthenticodeSignature -LiteralPath $f.FullName -ErrorAction SilentlyContinue
        $assinatura = "$($sig.Status)"
        if ($sig.Status -eq 'Valid') { $assinatura = "Valid: $($sig.SignerCertificate.Subject -replace '^CN=([^,]+).*','$1')" }
        elseif ($sig.Status -eq 'NotSigned') { $risco += 10; $motivos.Add('sem assinatura') }
        else { $risco += 30; $motivos.Add("assinatura $($sig.Status) (adulterada/expirada)") }
    }
    if ($Executaveis -contains $ext) { $risco += 5 }

    # Mark-of-the-Web: de onde veio?
    $motw = Get-Motw $f.FullName
    $origem = if ($motw) { $motw.HostUrl } else { '' }
    if ($motw -and $motw.ZoneId -eq '3' -and $Executaveis -contains $ext) { $motivos.Add('executável vindo da internet (ZoneId 3)') }
    if (-not $motw -and $Executaveis -contains $ext -and $f.FullName -like '*Downloads*') {
        $risco += 10; $motivos.Add('executável SEM marca de internet (veio de ISO/ZIP/7z ou a marca foi removida)')
    }

    [pscustomobject]@{
        Risco      = $risco
        Arquivo    = $f.FullName
        TipoReal   = $tipo
        Tamanho    = $f.Length
        Assinatura = $assinatura
        Zona       = if ($motw) { $motw.ZoneId } else { '' }
        Origem     = $origem
        Referer    = if ($motw) { $motw.ReferrerUrl } else { '' }
        SHA256     = (Get-FileHash -LiteralPath $f.FullName -Algorithm SHA256 -ErrorAction SilentlyContinue).Hash
        Motivos    = ($motivos -join '; ')
        Modificado = $f.LastWriteTime
    }
}

$resultado = $resultado | Sort-Object Risco -Descending
if ($Csv) { $resultado | Export-Csv -LiteralPath $Csv -NoTypeInformation -Encoding UTF8; Write-Host "[+] CSV salvo em $Csv" }
$resultado
Write-Host ("`n[*] {0} arquivo(s) auditado(s); {1} com risco >= 25. Próximo passo: 'desmonta scan <arquivo> -d'" -f `
    @($resultado).Count, @($resultado | Where-Object Risco -ge 25).Count)
