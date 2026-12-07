# Agente VDI autenticado para host fisico Windows (compativel com Windows PowerShell 5.1)
# Controla exclusivamente VMs com prefixo VDI-LAB- via VBoxManage.exe.

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

function Import-EnvFile {
    param([string]$Path)
    if (-not (Test-Path -LiteralPath $Path)) {
        return
    }
    foreach ($linha in Get-Content -LiteralPath $Path -Encoding UTF8) {
        $limpa = $linha.Trim()
        if ([string]::IsNullOrWhiteSpace($limpa) -or $limpa.StartsWith("#")) {
            continue
        }
        $pos = $limpa.IndexOf("=")
        if ($pos -lt 1) {
            continue
        }
        $chave = $limpa.Substring(0, $pos).Trim()
        $valor = $limpa.Substring($pos + 1).Trim().Trim("'`"")
        if ([string]::IsNullOrEmpty([Environment]::GetEnvironmentVariable($chave))) {
            [Environment]::SetEnvironmentVariable($chave, $valor, "Process")
        }
    }
}

$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
Import-EnvFile -Path (Join-Path $ScriptDir "vdi_agente.env")

function Get-Cfg {
    param([string]$Nome, [string]$Padrao = "")
    $v = [Environment]::GetEnvironmentVariable($Nome)
    if ([string]::IsNullOrWhiteSpace($v)) {
        return $Padrao
    }
    return $v.Trim()
}

$VDI_BIND_HOST = Get-Cfg "VDI_BIND_HOST" "192.168.56.1"
$VDI_PORT = [int](Get-Cfg "VDI_PORT" "8780")
$VDI_TOKEN = Get-Cfg "VDI_TOKEN" ""
$VDI_VBOXMANAGE = Get-Cfg "VDI_VBOXMANAGE" "C:\Program Files\Oracle\VirtualBox\VBoxManage.exe"
$VDI_BASE_VM = Get-Cfg "VDI_BASE_VM" "BASE-LINUX-v1"
$VDI_CLONE_DIR = Get-Cfg "VDI_CLONE_DIR" "E:\Virtual Box\VDI_Clones"
$VDI_REDE_INTERNA = Get-Cfg "VDI_REDE_INTERNA" "lab"

if ([string]::IsNullOrWhiteSpace($VDI_TOKEN)) {
    Write-Error "ERRO: defina VDI_TOKEN em vdi_agente.env ou nas variaveis de ambiente."
    exit 2
}
if (-not (Test-Path -LiteralPath $VDI_VBOXMANAGE)) {
    Write-Error "ERRO: VBoxManage.exe nao encontrado em $VDI_VBOXMANAGE"
    exit 2
}

$REGEX_VM_VDI = "^VDI-LAB-[a-z0-9-]{3,40}$"
$REGEX_IMAGEM = "^[A-Za-z0-9][A-Za-z0-9._-]{1,78}$"

function Test-TokenConstante {
    param([string]$Recebido, [string]$Esperado)
    if ([string]::IsNullOrEmpty($Recebido) -or [string]::IsNullOrEmpty($Esperado)) {
        return $false
    }
    $a = [System.Text.Encoding]::UTF8.GetBytes($Recebido)
    $b = [System.Text.Encoding]::UTF8.GetBytes($Esperado)
    if ($a.Length -ne $b.Length) {
        return $false
    }
    $diff = 0
    for ($i = 0; $i -lt $a.Length; $i++) {
        $diff = $diff -bor ($a[$i] -bxor $b[$i])
    }
    return ($diff -eq 0)
}

function Invoke-VBox {
    param([string[]]$Argumentos)
    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = $VDI_VBOXMANAGE
    $escaped = @()
    foreach ($arg in $Argumentos) {
        if ($arg -match '[\s"]') {
            $escaped += '"' + ($arg -replace '"', '\"') + '"'
        } else {
            $escaped += $arg
        }
    }
    $psi.Arguments = ($escaped -join " ")
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError = $true
    $psi.UseShellExecute = $false
    $psi.CreateNoWindow = $true
    $proc = New-Object System.Diagnostics.Process
    $proc.StartInfo = $psi
    [void]$proc.Start()
    $stdout = $proc.StandardOutput.ReadToEnd()
    $stderr = $proc.StandardError.ReadToEnd()
    $proc.WaitForExit()
    return @{
        ExitCode = $proc.ExitCode
        StdOut   = $stdout
        StdErr   = $stderr
    }
}

function Get-ListaVMs {
    $resTodas = Invoke-VBox @("list", "vms")
    $resAtivas = Invoke-VBox @("list", "runningvms")
    $ativas = New-Object System.Collections.Generic.HashSet[string]
    foreach ($linha in ($resAtivas.StdOut -split "`r?`n")) {
        if ($linha -match '^"([^"]+)"\s+\{([^}]+)\}') {
            [void]$ativas.Add($Matches[1])
        }
    }
    $lista = @()
    foreach ($linha in ($resTodas.StdOut -split "`r?`n")) {
        if ($linha -match '^"([^"]+)"\s+\{([^}]+)\}') {
            $nome = $Matches[1]
            $uuid = $Matches[2]
            $estado = "poweroff"
            if ($ativas.Contains($nome)) {
                $estado = "running"
            }
            $lista += @{
                nome   = $nome
                uuid   = $uuid
                estado = $estado
            }
        }
    }
    return $lista
}

function Get-IpGuest {
    param([string]$NomeVm)
    $r = Invoke-VBox @("guestproperty", "get", $NomeVm, "/VirtualBox/GuestInfo/Net/0/V4/IP")
    if ($r.ExitCode -eq 0 -and $r.StdOut -match 'Value:\s*([0-9]+\.[0-9]+\.[0-9]+\.[0-9]+)') {
        return $Matches[1]
    }
    return ""
}

function Get-MetricasHost {
    $cpuObj = Get-CimInstance -ClassName Win32_Processor | Measure-Object -Property LoadPercentage -Average
    $cpuPct = 0
    if ($null -ne $cpuObj -and $null -ne $cpuObj.Average) {
        $cpuPct = [math]::Round([double]$cpuObj.Average, 1)
    }
    $os = Get-CimInstance -ClassName Win32_OperatingSystem
    $ramTotalMb = [math]::Round(([double]$os.TotalVisibleMemorySize) / 1024.0, 0)
    $ramLivreMb = [math]::Round(([double]$os.FreePhysicalMemory) / 1024.0, 0)
    $ramUsadaMb = [math]::Max(0, $ramTotalMb - $ramLivreMb)

    $driveLetter = "C:"
    if ($VDI_CLONE_DIR -match '^([A-Za-z]:)') {
        $driveLetter = $Matches[1].ToUpper()
    }
    $disco = Get-CimInstance -ClassName Win32_LogicalDisk -Filter ("DeviceID='" + $driveLetter + "'")
    $discoLivreGb = 0
    $discoTotalGb = 0
    if ($null -ne $disco) {
        $discoLivreGb = [math]::Round(([double]$disco.FreeSpace) / 1GB, 1)
        $discoTotalGb = [math]::Round(([double]$disco.Size) / 1GB, 1)
    }

    $vboxVer = ""
    $rv = Invoke-VBox @("--version")
    if ($rv.ExitCode -eq 0) {
        $vboxVer = $rv.StdOut.Trim()
    }

    return @{
        ok             = $true
        host           = $env:COMPUTERNAME
        virtualbox     = $vboxVer
        cpu_pct        = $cpuPct
        ram_total_mb   = $ramTotalMb
        ram_livre_mb   = $ramLivreMb
        ram_usada_mb   = $ramUsadaMb
        disco_unidade  = $driveLetter
        disco_livre_gb = $discoLivreGb
        disco_total_gb = $discoTotalGb
    }
}

function Send-JsonResponse {
    param(
        [System.Net.HttpListenerResponse]$Response,
        [int]$StatusCode,
        [hashtable]$Body
    )
    $json = $Body | ConvertTo-Json -Depth 6 -Compress
    $bytes = [System.Text.Encoding]::UTF8.GetBytes($json)
    $Response.StatusCode = $StatusCode
    $Response.ContentType = "application/json; charset=utf-8"
    $Response.ContentLength64 = $bytes.Length
    $Response.OutputStream.Write($bytes, 0, $bytes.Length)
    $Response.OutputStream.Close()
}

function Read-JsonBody {
    param([System.Net.HttpListenerRequest]$Request)
    $reader = New-Object System.IO.StreamReader($Request.InputStream, [System.Text.Encoding]::UTF8)
    $raw = $reader.ReadToEnd()
    $reader.Close()
    if ([string]::IsNullOrWhiteSpace($raw)) {
        return $null
    }
    try {
        return ($raw | ConvertFrom-Json)
    } catch {
        return $null
    }
}

function Test-NomeVmVdi {
    param([string]$Nome)
    if ([string]::IsNullOrWhiteSpace($Nome)) {
        return $false
    }
    return ($Nome -cmatch $REGEX_VM_VDI)
}

function Handle-CriarInstancia {
    param($Dados)
    $nomeVm = [string]$Dados.nome_vm
    $imagem = [string]$Dados.imagem_base
    if ([string]::IsNullOrWhiteSpace($imagem)) {
        $imagem = $VDI_BASE_VM
    }
    $proprietario = [string]$Dados.proprietario
    if ([string]::IsNullOrWhiteSpace($proprietario)) {
        $proprietario = "console"
    }

    if (-not (Test-NomeVmVdi $nomeVm)) {
        return @{ status = 400; body = @{ erro = "nome_invalido"; mensagem = "Nome da VM deve seguir o padrao VDI-LAB-..." } }
    }
    if ($imagem -notmatch $REGEX_IMAGEM) {
        return @{ status = 400; body = @{ erro = "imagem_invalida"; mensagem = "Nome da imagem base invalido." } }
    }
    $cpus = 0
    $ramMb = 0
    try {
        $cpus = [int]$Dados.cpus
        $ramMb = [int]$Dados.ram_mb
    } catch {
        return @{ status = 400; body = @{ erro = "perfil_invalido"; mensagem = "cpus e ram_mb devem ser inteiros." } }
    }
    if ($cpus -lt 1 -or $cpus -gt 4) {
        return @{ status = 400; body = @{ erro = "cpus_invalido"; mensagem = "cpus deve estar entre 1 e 4." } }
    }
    if ($ramMb -lt 512 -or $ramMb -gt 4096) {
        return @{ status = 400; body = @{ erro = "ram_invalida"; mensagem = "ram_mb deve estar entre 512 e 4096." } }
    }

    $vms = Get-ListaVMs
    $baseObj = $null
    foreach ($v in $vms) {
        if ($v.nome -eq $nomeVm) {
            return @{ status = 409; body = @{ erro = "vm_existente"; mensagem = "Ja existe uma VM chamada $nomeVm." } }
        }
        if ($v.nome -eq $imagem) {
            $baseObj = $v
        }
    }
    if ($null -eq $baseObj) {
        return @{ status = 404; body = @{ erro = "base_ausente"; mensagem = "Imagem base $imagem nao encontrada no VirtualBox." } }
    }
    if ($baseObj.estado -ne "poweroff") {
        return @{ status = 409; body = @{ erro = "base_ligada"; mensagem = "A imagem base $imagem precisa estar desligada (poweroff)." } }
    }

    if (-not (Test-Path -LiteralPath $VDI_CLONE_DIR)) {
        New-Item -ItemType Directory -Path $VDI_CLONE_DIR -Force | Out-Null
    }

    $clonou = $false
    try {
        $rClone = Invoke-VBox @("clonevm", $imagem, "--name", $nomeVm, "--mode", "machine", "--register", "--basefolder", $VDI_CLONE_DIR)
        if ($rClone.ExitCode -ne 0) {
            throw ("clonevm falhou: " + $rClone.StdErr.Trim())
        }
        $clonou = $true

        $rMod = Invoke-VBox @("modifyvm", $nomeVm, "--cpus", [string]$cpus, "--memory", [string]$ramMb, "--nic1", "intnet", "--intnet1", $VDI_REDE_INTERNA, "--macaddress1", "auto")
        if ($rMod.ExitCode -ne 0) {
            throw ("modifyvm falhou: " + $rMod.StdErr.Trim())
        }

        [void](Invoke-VBox @("guestproperty", "set", $nomeVm, "/Console/Hostname", $nomeVm))
        [void](Invoke-VBox @("guestproperty", "set", $nomeVm, "/Console/Proprietario", $proprietario))

        $rStart = Invoke-VBox @("startvm", $nomeVm, "--type", "headless")
        if ($rStart.ExitCode -ne 0) {
            throw ("startvm falhou: " + $rStart.StdErr.Trim())
        }

        $ip = Get-IpGuest $nomeVm
        return @{
            status = 200
            body   = @{
                ok      = $true
                nome_vm = $nomeVm
                estado  = "running"
                ip      = $ip
                cpus    = $cpus
                ram_mb  = $ramMb
            }
        }
    } catch {
        $msgErro = $_.Exception.Message
        if ($clonou) {
            [void](Invoke-VBox @("controlvm", $nomeVm, "poweroff"))
            Start-Sleep -Seconds 2
            [void](Invoke-VBox @("unregistervm", $nomeVm, "--delete"))
        }
        return @{
            status = 500
            body   = @{
                erro     = "provisionamento_falhou"
                mensagem = ("Falha no provisionamento (recursos parciais limpos): " + $msgErro)
            }
        }
    }
}

function Handle-IniciarInstancia {
    param($Dados)
    $nomeVm = [string]$Dados.nome_vm
    if (-not (Test-NomeVmVdi $nomeVm)) {
        return @{ status = 400; body = @{ erro = "nome_invalido"; mensagem = "Operacao permitida apenas para VMs VDI-LAB-..." } }
    }
    $r = Invoke-VBox @("startvm", $nomeVm, "--type", "headless")
    if ($r.ExitCode -ne 0) {
        return @{ status = 500; body = @{ erro = "start_falhou"; mensagem = ("Falha ao iniciar " + $nomeVm + ": " + $r.StdErr.Trim()) } }
    }
    return @{ status = 200; body = @{ ok = $true; nome_vm = $nomeVm; estado = "running"; ip = (Get-IpGuest $nomeVm) } }
}

function Handle-DesligarInstancia {
    param($Dados)
    $nomeVm = [string]$Dados.nome_vm
    if (-not (Test-NomeVmVdi $nomeVm)) {
        return @{ status = 400; body = @{ erro = "nome_invalido"; mensagem = "Operacao permitida apenas para VMs VDI-LAB-..." } }
    }
    $acao = "acpipowerbutton"
    if ($Dados.forcar -eq $true) {
        $acao = "poweroff"
    }
    $r = Invoke-VBox @("controlvm", $nomeVm, $acao)
    if ($r.ExitCode -ne 0) {
        return @{ status = 500; body = @{ erro = "stop_falhou"; mensagem = ("Falha ao desligar " + $nomeVm + ": " + $r.StdErr.Trim()) } }
    }
    return @{ status = 200; body = @{ ok = $true; nome_vm = $nomeVm; acao = $acao; estado = "poweroff" } }
}

function Handle-ExcluirInstancia {
    param($Dados)
    $nomeVm = [string]$Dados.nome_vm
    if (-not (Test-NomeVmVdi $nomeVm)) {
        return @{ status = 400; body = @{ erro = "nome_invalido"; mensagem = "Exclusao permitida apenas para VMs VDI-LAB-..." } }
    }
    $vms = Get-ListaVMs
    $alvo = $null
    foreach ($v in $vms) {
        if ($v.nome -eq $nomeVm) {
            $alvo = $v
            break
        }
    }
    if ($null -eq $alvo) {
        return @{ status = 200; body = @{ ok = $true; nome_vm = $nomeVm; mensagem = "VM ja nao existia no VirtualBox." } }
    }
    if ($alvo.estado -eq "running") {
        [void](Invoke-VBox @("controlvm", $nomeVm, "poweroff"))
        Start-Sleep -Seconds 3
    }
    $r = Invoke-VBox @("unregistervm", $nomeVm, "--delete")
    if ($r.ExitCode -ne 0) {
        return @{ status = 500; body = @{ erro = "excluir_falhou"; mensagem = ("Falha ao excluir " + $nomeVm + ": " + $r.StdErr.Trim()) } }
    }
    return @{ status = 200; body = @{ ok = $true; nome_vm = $nomeVm; excluida = $true } }
}

$prefixo = "http://" + $VDI_BIND_HOST + ":" + $VDI_PORT + "/"
$listener = New-Object System.Net.HttpListener
$listener.Prefixes.Add($prefixo)
$listener.Start()
Write-Host ("[vdi-agente] Escutando em " + $prefixo + " | Base: " + $VDI_BASE_VM)

try {
    while ($listener.IsListening) {
        $ctx = $listener.GetContext()
        $req = $ctx.Request
        $res = $ctx.Response
        try {
            $auth = $req.Headers["Authorization"]
            $tokenRecebido = ""
            if (-not [string]::IsNullOrEmpty($auth) -and $auth.StartsWith("Bearer ")) {
                $tokenRecebido = $auth.Substring(7).Trim()
            }
            if (-not (Test-TokenConstante -Recebido $tokenRecebido -Esperado $VDI_TOKEN)) {
                Send-JsonResponse -Response $res -StatusCode 401 -Body @{ erro = "nao_autorizado"; mensagem = "Token invalido." }
                continue
            }

            $rota = $req.Url.AbsolutePath
            $metodo = $req.HttpMethod.ToUpper()

            if ($metodo -eq "GET" -and $rota -eq "/saude") {
                Send-JsonResponse -Response $res -StatusCode 200 -Body (Get-MetricasHost)
            } elseif ($metodo -eq "GET" -and $rota -eq "/vms") {
                $todas = Get-ListaVMs
                $baseInfo = @{ nome = $VDI_BASE_VM; existe = $false; estado = "ausente" }
                $instancias = @()
                foreach ($v in $todas) {
                    if ($v.nome -eq $VDI_BASE_VM) {
                        $baseInfo = @{ nome = $v.nome; existe = $true; estado = $v.estado; uuid = $v.uuid }
                    } elseif (Test-NomeVmVdi $v.nome) {
                        $ip = ""
                        if ($v.estado -eq "running") {
                            $ip = Get-IpGuest $v.nome
                        }
                        $instancias += @{
                            nome_vm = $v.nome
                            uuid    = $v.uuid
                            estado  = $v.estado
                            ip      = $ip
                        }
                    }
                }
                Send-JsonResponse -Response $res -StatusCode 200 -Body @{
                    imagem_base = $baseInfo
                    instancias  = $instancias
                }
            } elseif ($metodo -eq "POST") {
                $dados = Read-JsonBody -Request $req
                if ($null -eq $dados) {
                    Send-JsonResponse -Response $res -StatusCode 400 -Body @{ erro = "json_invalido"; mensagem = "Corpo JSON invalido." }
                    continue
                }
                if ($rota -eq "/instancias/criar") {
                    $out = Handle-CriarInstancia -Dados $dados
                    Send-JsonResponse -Response $res -StatusCode $out.status -Body $out.body
                } elseif ($rota -eq "/instancias/iniciar") {
                    $out = Handle-IniciarInstancia -Dados $dados
                    Send-JsonResponse -Response $res -StatusCode $out.status -Body $out.body
                } elseif ($rota -eq "/instancias/desligar") {
                    $out = Handle-DesligarInstancia -Dados $dados
                    Send-JsonResponse -Response $res -StatusCode $out.status -Body $out.body
                } elseif ($rota -eq "/instancias/excluir") {
                    $out = Handle-ExcluirInstancia -Dados $dados
                    Send-JsonResponse -Response $res -StatusCode $out.status -Body $out.body
                } else {
                    Send-JsonResponse -Response $res -StatusCode 404 -Body @{ erro = "nao_encontrado"; mensagem = "Rota inexistente." }
                }
            } else {
                Send-JsonResponse -Response $res -StatusCode 404 -Body @{ erro = "nao_encontrado"; mensagem = "Rota inexistente." }
            }
        } catch {
            Send-JsonResponse -Response $res -StatusCode 500 -Body @{ erro = "erro_interno"; mensagem = $_.Exception.Message }
        }
    }
} finally {
    $listener.Stop()
    $listener.Close()
}
