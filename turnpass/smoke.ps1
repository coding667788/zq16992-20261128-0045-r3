# 一键验收：重建夹具 -> 端到端驱动 -> 全量 unittest。
# 全部使用 Python 隔离模式（-I），UTF-8 输出，仅依赖标准库。
$ErrorActionPreference = "Stop"
$env:PYTHONIOENCODING = "utf-8"
$root = Split-Path -Parent $MyInvocation.MyCommand.Path
Set-Location $root

Write-Host "==> [1/3] 重建确定性夹具" -ForegroundColor Cyan
python -I fixtures\build_fixtures.py

Write-Host "==> [2/3] 四份夹具端到端驱动" -ForegroundColor Cyan
python -I fixtures\run_fixtures.py

Write-Host "==> [3/3] 全量 unittest（含独立穷举与双进程并发）" -ForegroundColor Cyan
python -I run_tests.py
exit $LASTEXITCODE
