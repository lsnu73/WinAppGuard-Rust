<#
.SYNOPSIS
    采样 WinAppGuard 相关进程的内存基线（Working Set / Private Bytes / 句柄数 / 线程数 / CPU）。

.DESCRIPTION
    按进程名或 PID 周期性采样，输出 Markdown 表格；指定 -CsvPath 时同时写入 CSV 便于归档。
    适用于原版（C#）与 Rust 版的同场景对比。需要管理员权限才能读取以 SYSTEM 运行的服务进程的部分指标。

.EXAMPLE
    .\tools\measure-memory.ps1 -Label "空载-仅首页" -Samples 5 -IntervalSeconds 2 -CsvPath baseline-idle.csv

.EXAMPLE
    .\tools\measure-memory.ps1 -Label "全检测开启" -ProcessName WinAppGuard,WinAppGuardSvc,suricata,MsMpEng -SampleProcesses
#>
param(
    [string]$Label = "未命名场景",
    [string[]]$ProcessName = @("WinAppGuard", "WinAppGuardSvc", "suricata"),
    [int[]]$ProcessId = @(),
    [int]$Samples = 5,
    [int]$IntervalSeconds = 2,
    [string]$CsvPath = "",
    [switch]$PerProcess
)

$ErrorActionPreference = "Stop"

if ($Samples -lt 1) { throw "-Samples 必须 >= 1" }
if ($IntervalSeconds -lt 1) { throw "-IntervalSeconds 必须 >= 1" }

function Get-TargetProcesses {
    $targets = @()
    if ($ProcessId.Count -gt 0) {
        foreach ($id in $ProcessId) {
            $p = Get-Process -Id $id -ErrorAction SilentlyContinue
            if ($null -ne $p) { $targets += $p }
        }
    }
    if ($ProcessName.Count -gt 0) {
        foreach ($name in $ProcessName) {
            $targets += @(Get-Process -Name $name -ErrorAction SilentlyContinue)
        }
    }
    return @($targets | Sort-Object Id -Unique)
}

function Get-SampleRow {
    param([string]$Name, [System.Diagnostics.Process[]]$Procs)
    $ws = 0.0
    $private = 0.0
    $handles = 0
    $threads = 0
    $cpu = 0.0
    $count = 0
    foreach ($p in $Procs) {
        $count++
        $ws += [double]$p.WorkingSet64
        $private += [double]$p.PrivateMemorySize64
        try { $handles += [int]$p.HandleCount } catch { }
        try { $threads += [int]$p.Threads.Count } catch { }
        try { $cpu += [double]$p.TotalProcessorTime.TotalSeconds } catch { }
    }
    [pscustomobject]@{
        Time        = (Get-Date).ToString("yyyy-MM-dd HH:mm:ss")
        Scenario    = $Label
        Process     = $Name
        Count       = $count
        WorkingSetMB = [math]::Round($ws / 1MB, 2)
        PrivateMB   = [math]::Round($private / 1MB, 2)
        Handles     = $handles
        Threads     = $threads
        CpuSeconds  = [math]::Round($cpu, 2)
    }
}

$rows = @()
for ($i = 0; $i -lt $Samples; $i++) {
    $procs = Get-TargetProcesses
    if ($procs.Count -eq 0) {
        Write-Warning "第 $($i + 1) 次采样未找到目标进程（$($ProcessName -join ', ')）。"
    }

    if ($PerProcess) {
        foreach ($group in ($procs | Group-Object ProcessName)) {
            $rows += Get-SampleRow -Name $group.Name -Procs @($group.Group)
        }
        if ($procs.Count -eq 0) {
            $rows += Get-SampleRow -Name "(未运行)" -Procs @()
        }
    } else {
        $rows += Get-SampleRow -Name "TOTAL" -Procs @($procs)
        foreach ($group in ($procs | Group-Object ProcessName)) {
            $rows += Get-SampleRow -Name $group.Name -Procs @($group.Group)
        }
    }

    if ($i -lt ($Samples - 1)) { Start-Sleep -Seconds $IntervalSeconds }
}

Write-Host ""
Write-Host "=== 内存采样：$Label（$Samples 次，间隔 ${IntervalSeconds}s） ==="
$rows | Format-Table -AutoSize

$summary = $rows | Group-Object Process | ForEach-Object {
    $items = $_.Group
    [pscustomobject]@{
        Process          = $_.Name
        AvgWorkingSetMB  = [math]::Round((($items | Measure-Object WorkingSetMB -Average).Average), 2)
        MaxWorkingSetMB  = [math]::Round((($items | Measure-Object WorkingSetMB -Maximum).Maximum), 2)
        AvgPrivateMB     = [math]::Round((($items | Measure-Object PrivateMB -Average).Average), 2)
        MaxPrivateMB     = [math]::Round((($items | Measure-Object PrivateMB -Maximum).Maximum), 2)
        MaxHandles       = ($items | Measure-Object Handles -Maximum).Maximum
        MaxThreads       = ($items | Measure-Object Threads -Maximum).Maximum
        CpuDeltaSeconds  = [math]::Round(($items[-1].CpuSeconds - $items[0].CpuSeconds), 2)
    }
}
Write-Host "=== 汇总 ==="
$summary | Format-Table -AutoSize

if ($CsvPath -ne "") {
    $rows | Export-Csv -Path $CsvPath -NoTypeInformation -Encoding UTF8
    Write-Host "CSV 已写入：$CsvPath"
}
