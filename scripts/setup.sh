#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_DIR="$(dirname "$SCRIPT_DIR")"

GREEN='\033[0;32m'
RED='\033[0;31m'
YELLOW='\033[1;33m'
NC='\033[0m'

log()  { echo -e "${GREEN}[INFO]${NC} $1"; }
warn() { echo -e "${YELLOW}[WARN]${NC} $1"; }
err()  { echo -e "${RED}[ERROR]${NC} $1" >&2; exit 1; }

# 1. Verificar dependências obrigatórias
log "Verificando dependências..."
for cmd in docker python3; do
  command -v "$cmd" &>/dev/null || err "$cmd não encontrado. Instale antes de continuar."
done
log "Dependências OK."

# 2. Instalar Trivy se ausente
if ! command -v trivy &>/dev/null; then
  log "Instalando Trivy..."
  curl -sfL https://raw.githubusercontent.com/aquasecurity/trivy/main/contrib/install.sh \
    | sh -s -- -b ~/.local/bin
  export PATH="$HOME/.local/bin:$PATH"
  log "Trivy instalado: $(trivy --version | head -1)"
else
  log "Trivy já instalado: $(trivy --version | head -1)"
fi

# 3. Instalar Semgrep se ausente
if ! command -v semgrep &>/dev/null; then
  log "Instalando Semgrep..."
  pip3 install semgrep --quiet
  log "Semgrep instalado: $(semgrep --version)"
else
  log "Semgrep já instalado: $(semgrep --version)"
fi

# 4. Instalar Gitleaks se ausente
if ! command -v gitleaks &>/dev/null; then
  log "Instalando Gitleaks..."
  GITLEAKS_VERSION="8.18.4"
  curl -sSLo /tmp/gitleaks.tar.gz \
    "https://github.com/zricethezav/gitleaks/releases/download/v${GITLEAKS_VERSION}/gitleaks_${GITLEAKS_VERSION}_linux_x64.tar.gz"
  tar -xzf /tmp/gitleaks.tar.gz -C ~/.local/bin gitleaks
  chmod +x ~/.local/bin/gitleaks
  export PATH="$HOME/.local/bin:$PATH"
  log "Gitleaks instalado: $(gitleaks version)"
else
  log "Gitleaks já instalado: $(gitleaks version)"
fi

# 5. Instalar Checkov se ausente
if ! command -v checkov &>/dev/null; then
  log "Instalando Checkov..."
  pip3 install checkov --quiet
  log "Checkov instalado: $(checkov --version)"
else
  log "Checkov já instalado: $(checkov --version)"
fi

cd "$PROJECT_DIR"

PASS=0
FAIL=0
RESULTS=()

run_check() {
  local name="$1"
  local cmd="$2"
  log "Rodando $name..."
  if eval "$cmd" > "/tmp/${name}-output.txt" 2>&1; then
    RESULTS+=("  ✅ $name: PASSOU")
    ((PASS++)) || true
  else
    RESULTS+=("  ❌ $name: FALHOU (findings detectados)")
    ((FAIL++)) || true
  fi
}

# 6. Gitleaks
run_check "Gitleaks" "gitleaks detect --source . --no-git --redact"

# 7. Semgrep
run_check "Semgrep" "semgrep --config p/python --config .semgrep/rules.yml --severity ERROR --error app/"

# 8. Build Docker + Trivy image scan
log "Buildando imagem Docker..."
docker build -t devsecops-demo:local . -q
run_check "Trivy (imagem)" "trivy image --exit-code 1 --severity CRITICAL,HIGH --ignore-unfixed devsecops-demo:local"
run_check "Trivy (deps)" "trivy fs --exit-code 1 --severity CRITICAL,HIGH app/requirements.txt"

# 9. Checkov
run_check "Checkov" "checkov -f Dockerfile --framework dockerfile --quiet"

# Resumo
echo ""
echo "=============================================="
echo " DevSecOps Pipeline — Resumo Local"
echo "=============================================="
for result in "${RESULTS[@]}"; do
  echo "$result"
done
echo ""
echo "Passou: ${PASS} | Falhou: ${FAIL}"
echo ""
if [ "${FAIL}" -gt 0 ]; then
  echo "Nota: findings acima são INTENCIONAIS para demonstração."
  echo "Ver docs/findings-example.md para detalhes."
fi
echo "=============================================="
