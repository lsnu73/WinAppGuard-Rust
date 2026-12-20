#Requires -Version 5.1
<#
.SYNOPSIS
    清理 WinAppGuard 残留的 WFP 拦截过滤器，修复「应用被拦截后再也无法恢复联网」。

.DESCRIPTION
    该程序的拦截不在 Windows 防火墙规则库里（netsh advfirewall / 控制面板看不到），
    而是写进了 Windows Filtering Platform (WFP)：

        sublayer 键 : 6b1f0d2a-8e34-4c77-9f5b-2a7d3c8e1b60  （显示名 "WinAppGuard"）
        描述前缀    : AppGuard|1|<Feature>|
        显示名前缀  : AppGuard_<Feature>

    这些过滤器带 FWPM_FILTER_FLAG_PERSISTENT 且 sublayer 也是 PERSISTENT，
    所以服务崩溃、状态文件丢失后依然长时间生效 —— 界面上点「解除拦截」没用，
    因为解除逻辑是按 key 精确删除，key 派生不一致时就静默返回“没删到”。

    本脚本按「我们自己的标记」枚举并删除，不依赖 key 派生，因此能救回残留拦截。

.PARAMETER ListOnly
    只列出匹配到的过滤器，不删除。

.PARAMETER RemoveSublayer
    删除所有匹配过滤器后，连同 WinAppGuard 的 WFP sublayer 一起删除。

.EXAMPLE
    # 先看要删什么（管理员 PowerShell）
    .\repair-stuck-blocks.ps1 -ListOnly

.EXAMPLE
    # 停服务后执行清理
    Stop-Service WinAppGuardSvc -ErrorAction SilentlyContinue
    .\repair-stuck-blocks.ps1 -ListOnly
    .\repair-stuck-blocks.ps1 -RemoveSublayer
#>
[CmdletBinding(SupportsShouldProcess = $true)]
param(
    [switch]$ListOnly,
    [switch]$RemoveSublayer,
    [string]$DumpPath = (Join-Path $env:TEMP "wag-wfp-filters.xml")
)

$ErrorActionPreference = 'Stop'

$SERVICE_NAME  = 'WinAppGuardSvc'
$SUBLayer_KEY = [guid]'6b1f0d2a-8e34-4c77-9f5b-2a7d3c8e1b60'
$DESC_PREFIX   = 'AppGuard|1|'
$NAME_PREFIX   = 'AppGuard_'

function Assert-Administrator {
    $identity  = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = New-Object Security.Principal.WindowsPrincipal($identity)
    if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        throw "需要管理员权限。请以管理员身份打开 PowerShell 后重新运行本脚本。"
    }
}

if (-not ('WagWfp' -as [type])) {
    Add-Type -Namespace '' -Name 'WagWfp' -MemberDefinition @'
[System.Runtime.InteropServices.DllImport("fwpuclnt.dll")]
private static extern uint FwpmEngineOpen0(
    [System.Runtime.InteropServices.MarshalAs(System.Runtime.InteropServices.UnmanagedType.LPWStr)] string serverName,
    uint authnService,
    System.IntPtr authIdentity,
    System.IntPtr session,
    out System.IntPtr engineHandle);

[System.Runtime.InteropServices.DllImport("fwpuclnt.dll")]
private static extern uint FwpmEngineClose0(System.IntPtr engineHandle);

[System.Runtime.InteropServices.DllImport("fwpuclnt.dll")]
private static extern uint FwpmFilterDeleteByKey0(System.IntPtr engineHandle, ref System.Guid key);

[System.Runtime.InteropServices.DllImport("fwpuclnt.dll")]
private static extern uint FwpmSubLayerDeleteByKey0(System.IntPtr engineHandle, ref System.Guid key);

public static System.IntPtr Open() {
    System.IntPtr handle;
    uint rc = FwpmEngineOpen0(null, 0x000A /* RPC_C_AUTHN_WINNT */, System.IntPtr.Zero, System.IntPtr.Zero, out handle);
    if (rc != 0) {
        throw new System.ComponentModel.Win32Exception(unchecked((int)rc), "FwpmEngineOpen0 failed");
    }
    return handle;
}

public static uint DeleteFilter(System.IntPtr engine, System.Guid key) {
    return FwpmFilterDeleteByKey0(engine, ref key);
}

public static uint DeleteSublayer(System.IntPtr engine, System.Guid key) {
    return FwpmSubLayerDeleteByKey0(engine, ref key);
}

public static void Close(System.IntPtr engine) {
    FwpmEngineClose0(engine);
}
'@
}

function Get-WfpFilterItems {
    param([string]$Path)
    if (Test-Path -LiteralPath $Path) { Remove-Item -LiteralPath $Path -Force -ErrorAction SilentlyContinue }
    $output = & netsh wfp show filters file="$Path" 2>&1 | Out-String
    if (-not (Test-Path -LiteralPath $Path)) {
        throw "netsh wfp show filters 失败：$($output.Trim())"
    }
    $doc = New-Object System.Xml.XmlDocument
    $doc.Load($Path)
    return $doc.SelectNodes('//filters/item')
}

function Get-NodeText {
    param($Item, [string]$Path)
    $node = $Item.SelectSingleNode($Path)
    if ($null -eq $node) { return '' }
    return $node.InnerText.Trim()
}

Assert-Administrator

$running = Get-Service -Name $SERVICE_NAME -ErrorAction SilentlyContinue |
    Where-Object { $_.Status -eq 'Running' }
if ($running) {
    Write-Warning "$SERVICE_NAME 正在运行。服务会把规则重新下发到 WFP，建议先 Stop-Service $SERVICE_NAME 再清理。"
}

$items = Get-WfpFilterItems -Path $DumpPath
Write-Host "已枚举 WFP 过滤器：$($items.Count) 条（原始 XML: $DumpPath）"

$targets = @()
foreach ($item in $items) {
    $desc   = Get-NodeText $item 'displayData/description'
    $name   = Get-NodeText $item 'displayData/name'
    $subKey = Get-NodeText $item 'subLayerKey'
    $isOurs = $desc.StartsWith($DESC_PREFIX) -or $name.StartsWith($NAME_PREFIX)
    if (-not $isOurs -and $subKey) {
        $parsed = [guid]::Empty
        if ([guid]::TryParse($subKey, [ref]$parsed) -and $parsed -eq $SUBLayer_KEY) { $isOurs = $true }
    }
    if (-not $isOurs) { continue }

    $keyText = Get-NodeText $item 'filterKey'
    $parsedKey = [guid]::Empty
    if (-not [guid]::TryParse($keyText, [ref]$parsedKey)) { continue }

    $targets += [pscustomobject]@{
        Key         = $parsedKey
        Name        = $name
        Description = $desc
        Action      = Get-NodeText $item 'action/type'
        Layer       = Get-NodeText $item 'layerKey'
        Weight      = Get-NodeText $item 'weight'
    }
}

if ($targets.Count -eq 0) {
    Write-Host "未找到 WinAppGuard 的 WFP 残留过滤器 —— 拦截不在这里（检查 service 是否在运行 / 规则库是否仍有 block 规则）。"
    return
}

$targets | Select-Object @{n = 'Feature'; e = { ($_.Description -split '\|')[2] } },
                          @{n = 'Target';  e = { ($_.Description -split '\|', 4)[3] } },
                          Action, Weight, Name, Key |
    Format-Table -AutoSize | Out-String -Width 220 | Write-Host

Write-Host "匹配到 $($targets.Count) 条 WinAppGuard 过滤器。"

if ($ListOnly) {
    Write-Host "-ListOnly 已指定，不执行删除。"
    return
}

$engine = [WagWfp]::Open()
try {
    $deleted = 0
    $failed  = 0
    foreach ($t in $targets) {
        if (-not $PSCmdlet.ShouldProcess("$($t.Name) [$($t.Description)] $($t.Key)", 'Delete WFP filter')) { continue }
        $key = $t.Key
        $rc = [WagWfp]::DeleteFilter($engine, $key)
        if ($rc -eq 0) {
            $deleted++
        } else {
            $failed++
            $ex = New-Object System.ComponentModel.Win32Exception ([int]$rc)
            Write-Warning "删除失败 ($('0x{0:X8}' -f $rc) $($ex.Message)): $($t.Description)"
        }
    }
    Write-Host "已删除 $deleted 条过滤器，失败 $failed 条。"

    if ($RemoveSublayer -and $failed -eq 0) {
        $subKey = $SUBLayer_KEY
        $rc = [WagWfp]::DeleteSublayer($engine, $subKey)
        if ($rc -eq 0 -or $rc -eq 0x80320003) {
            Write-Host "已删除 WinAppGuard WFP sublayer。"
        } else {
            $ex = New-Object System.ComponentModel.Win32Exception ([int]$rc)
            Write-Warning "删除 sublayer 失败 ($('0x{0:X8}' -f $rc) $($ex.Message))。服务下次启动会重建它，可忽略。"
        }
    }
} finally {
    [WagWfp]::Close($engine)
}

Write-Host ""
Write-Host "完成。如服务仍在运行且规则库里保留着 block 规则，重启服务会重新下发拦截："
Write-Host "  1) 在界面里删除对应拦截规则，或执行 cli: ui.exe unblock-all / ui.exe network-unblock-all（管理员）"
Write-Host "  2) 再 Start-Service $SERVICE_NAME"
