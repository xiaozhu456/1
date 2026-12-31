# One-way Git-tracked deployment script for asset_graph -> ag-dev:/opt/asset-graph
# Usage: .\deploy\sync_and_deploy.ps1 [-HostAlias ag-dev] [-SkipFrontend] [-SkipTests]
param(
    [string]$HostAlias = "ag-dev",
    [switch]$SkipFrontend,
    [switch]$SkipTests
)

$ErrorActionPreference = "Stop"
$RepoRoot = (Resolve-Path "$PSScriptRoot\..").Path
$Commit = (git -C $RepoRoot rev-parse --short HEAD).Trim()
$Stamp = Get-Date -Format "yyyyMMdd_HHmmss"
$TmpTar = Join-Path $env:TEMP "ag_deploy_$Stamp.tar.gz"

Write-Host "[1/5] Packaging tracked asset_graph/web/tests from commit $Commit..."
$Tracked = git -C $RepoRoot ls-files asset_graph web tests scripts/handoff_bridge.py docker-compose.yml Dockerfile Dockerfile.spa requirements.txt alembic.ini .env.example
if (-not $Tracked) { throw "No tracked files found." }

$ListFile = Join-Path $env:TEMP "ag_deploy_list_$Stamp.txt"
$Tracked | Set-Content -Encoding ascii $ListFile
tar -czf $TmpTar -C $RepoRoot -T $ListFile
Remove-Item -Force $ListFile

Write-Host "[2/5] Uploading to ${HostAlias}:/tmp/ag_deploy.tar.gz..."
scp -q $TmpTar "${HostAlias}:/tmp/ag_deploy.tar.gz"
Remove-Item -Force $TmpTar

$DoFe = if ($SkipFrontend) { "0" } else { "1" }
$DoTests = if ($SkipTests) { "0" } else { "1" }

$RemoteScript = @"
set -euo pipefail
tar -xzf /tmp/ag_deploy.tar.gz -C /opt/asset-graph
rm -f /tmp/ag_deploy.tar.gz
if [ "$DoFe" = "1" ]; then
  echo "[3/5] Building frontend (vue-tsc && vite build)..."
  cd /opt/asset-graph/web && npm run build
else
  echo "[3/5] Skipping frontend build."
fi
echo "[4/5] Rebuilding & restarting backend containers..."
cd /opt/asset-graph
docker compose build api worker-io worker-cpu beat
docker compose up -d --no-deps api worker-io worker-cpu beat
echo "$Commit" > /opt/asset-graph/.deployed_commit
if [ "$DoTests" = "1" ]; then
  echo "[5/5] Running container unittest gate..."
  docker exec asset-graph-api-1 rm -rf /tmp/ag_tests
  docker cp /opt/asset-graph/tests asset-graph-api-1:/tmp/ag_tests
  docker exec -e PYTHONPATH=/app:/tmp/ag_tests asset-graph-api-1 python -m unittest test_enum_db_parity test_v3_capabilities test_v3_2_attack_paths_and_whitebox test_noise_reduction_fixes test_p0_cors_and_backoff test_arch_hardening test_cluster_concurrency test_p4_refactor_and_cron test_client_and_quality test_v2_3_deep_discovery test_v2_2_tools_and_ai test_cli_scanners test_free_intel test_mapping_multi test_runner_concurrency test_combat_fixes test_auth_password_change test_expansion_and_handoff test_final_mile test_max_capability test_flywheel_and_spa test_ai_chain test_qa_audit_fixes test_systemic_reliability
  docker exec asset-graph-api-1 rm -rf /tmp/ag_tests
fi
echo "HEALTH CHECK:"
curl -fsS http://192.168.8.134:8080/api/v1/health
echo ""
echo "DEPLOY_OK commit=$Commit"
"@

$RemoteScript | ssh -o BatchMode=yes -o ConnectTimeout=10 $HostAlias "tr -d '\r' | bash -s"
if ($LASTEXITCODE -ne 0) {
    throw "Remote deploy failed with exit code $LASTEXITCODE"
}
