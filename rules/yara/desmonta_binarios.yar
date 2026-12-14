/*
   Desmonta — regras para executáveis, payloads escondidos e famílias genéricas.
*/

import "pe"
import "math"

rule PE_Empacotado_UPX
{
    meta:
        descricao = "Executável comprimido com UPX"
        mitre = "T1027.002"
        peso = 15
    strings:
        $u0 = "UPX0"
        $u1 = "UPX1"
        $u2 = "UPX!"
    condition:
        uint16(0) == 0x5A4D and 2 of them
}

rule PE_Secao_Alta_Entropia
{
    meta:
        descricao = "Seção executável com entropia > 7.2 (código comprimido/cifrado)"
        mitre = "T1027.002"
        peso = 10
    condition:
        uint16(0) == 0x5A4D and
        for any s in pe.sections : (
            s.characteristics & pe.SECTION_MEM_EXECUTE and s.raw_data_size > 4096 and
            math.entropy(s.raw_data_offset, s.raw_data_size) > 7.2
        )
}

rule PE_Embutido_Em_Outro_Arquivo
{
    meta:
        descricao = "Executável escondido dentro de um arquivo que não começa com MZ"
        mitre = "T1027.009"
        peso = 30
    strings:
        $stub = "This program cannot be run in DOS mode"
    condition:
        uint16(0) != 0x5A4D and $stub
}

rule PE_Em_Base64
{
    meta:
        descricao = "Cabeçalho MZ codificado em Base64 (TVqQ / TVpQ / TVoA)"
        mitre = "T1027"
        peso = 30
    strings:
        $b1 = "TVqQAAMAAAAEAAAA"
        $b2 = "TVpQAAIAAAAEAA8A"
        $b3 = "TVoAAAAAAAAAAAAA"
        $b4 = "TVqAAAEAAAAEABAA"
    condition:
        any of them
}

rule PE_Invertido_Ou_Hex
{
    meta:
        descricao = "Executável armazenado ao contrário ou em texto hexadecimal"
        mitre = "T1027"
        peso = 30
    strings:
        $rev = "edom SOD ni nur eb tonnac margorp sihT"
        $hex = "4D5A90000300000004000000FFFF" nocase
    condition:
        any of them
}

rule Infostealer_Alvos_Navegador
{
    meta:
        descricao = "Procura bancos de senha/cookie de navegadores e carteiras + canal de envio"
        mitre = "T1555.003"
        peso = 35
    strings:
        $n1 = "\\Google\\Chrome\\User Data" nocase wide ascii
        $n2 = "\\Mozilla\\Firefox\\Profiles" nocase wide ascii
        $n3 = "\\Microsoft\\Edge\\User Data" nocase wide ascii
        $n4 = "Login Data" wide ascii
        $n5 = "logins.json" wide ascii
        $w1 = "wallet.dat" nocase wide ascii
        $w2 = "Exodus" wide ascii
        $w3 = "MetaMask" nocase wide ascii
        $x1 = "api.telegram.org/bot" nocase wide ascii
        $x2 = "discord.com/api/webhooks" nocase wide ascii
        $x3 = "CryptUnprotectData" ascii
    condition:
        3 of ($n*, $w*) and any of ($x*)
}

rule Ransomware_Comportamento
{
    meta:
        descricao = "Apaga backups do Windows e/ou contém nota de resgate"
        mitre = "T1490"
        peso = 45
    strings:
        $v1 = "vssadmin delete shadows" nocase wide ascii
        $v2 = "shadowcopy delete" nocase wide ascii
        $v3 = "bcdedit /set {default} recoveryenabled no" nocase wide ascii
        $v4 = "wbadmin delete catalog" nocase wide ascii
        $n1 = "your files have been encrypted" nocase wide ascii
        $n2 = ".onion" nocase wide ascii
        $n3 = "bitcoin" nocase wide ascii
    condition:
        any of ($v*) or 2 of ($n*)
}

rule Injecao_Processo_APIs
{
    meta:
        descricao = "Importa o trio de injeção remota em processo"
        mitre = "T1055"
        peso = 20
    condition:
        uint16(0) == 0x5A4D and
        pe.imports("kernel32.dll", "VirtualAllocEx") and
        pe.imports("kernel32.dll", "WriteProcessMemory") and
        pe.imports("kernel32.dll", "CreateRemoteThread")
}

rule Anti_VM_Sandbox
{
    meta:
        descricao = "Strings de detecção de máquina virtual/sandbox"
        mitre = "T1497.001"
        peso = 15
    strings:
        $a1 = "VBoxService" nocase wide ascii
        $a2 = "VBoxTray" nocase wide ascii
        $a3 = "vmtoolsd" nocase wide ascii
        $a4 = "SbieDll.dll" nocase wide ascii
        $a5 = "wine_get_unix_file_name" ascii
        $a6 = "VMware" nocase wide ascii
        $a7 = "QEMU" wide ascii
        $a8 = "x64dbg" nocase wide ascii
        $a9 = "ollydbg" nocase wide ascii
        $a10 = "procmon" nocase wide ascii
    condition:
        3 of them
}

rule EICAR_Arquivo_Teste
{
    meta:
        descricao = "Arquivo de teste padrão EICAR (não é malware, existe para testar antivírus)"
        peso = 60
    strings:
        $e = "X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"
    condition:
        $e at 0
}
