# DevSecOps Pipeline — Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.
> **Report format:** máximo 5 linhas — status, arquivos criados, SHA do commit, concerns.

**Goal:** Construir um pipeline DevSecOps com GitHub Actions (Gitleaks + Semgrep + Trivy + Checkov em paralelo com security gate) sobre uma API Python com vulnerabilidades intencionais para demonstração.

**Architecture:** Repositório com app FastAPI mínima (com vulns intencionais) + workflow `.github/workflows/security.yml` com 4 jobs paralelos de segurança + 1 job `security-gate` que falha se qualquer scanner encontrar findings críticos. O pipeline falha intencionalmente para demonstrar os scanners em ação — o README explica que isso é proposital.

**Tech Stack:** Python 3.11, FastAPI, GitHub Actions, Gitleaks v8, Semgrep OSS, Trivy, Checkov, Docker

---

## Mapa de Arquivos

| Arquivo | Responsabilidade |
|---------|-----------------|
| `app/main.py` | FastAPI com GET /health e GET /items; inclui `dangerous_eval()` intencional |
| `app/requirements.txt` | Deps com Pillow==9.0.0 (CVE HIGH intencional) |
| `Dockerfile` | Imagem python:3.11-slim; roda como root (Checkov finding intencional) |
| `.dockerignore` | Exclui .git, __pycache__, .env do contexto Docker |
| `.semgrep/rules.yml` | Regra customizada: detecta uso de eval() |
| `.github/workflows/security.yml` | Pipeline: gitleaks + semgrep + trivy + checkov (paralelo) + security-gate |
| `scripts/setup.sh` | Instala ferramentas e roda todos os scans localmente |
| `docs/findings-example.md` | Documenta os findings esperados com saída real |
| `README.md` | Arquitetura, uso, findings intencionais, como replicar |

---

## Task 1: Project Init

**Files:**
- Create: `.gitignore`
- Create: `openspec/changes/devsecops-pipeline/proposal.md`
- Create: `openspec/changes/devsecops-pipeline/specs/pipeline/spec.md`

- [ ] **Step 1: Verificar localização**

```bash
ls /home/fabio/DevOps/Projetos/Portifolio/
```

Expected: diretório `projeto-04-devsecops-pipeline` presente.

- [ ] **Step 2: Criar estrutura de diretórios**

```bash
cd /home/fabio/DevOps/Projetos/Portifolio/projeto-04-devsecops-pipeline
mkdir -p app
mkdir -p .semgrep
mkdir -p .github/workflows
mkdir -p scripts
mkdir -p docs/findings
mkdir -p openspec/changes/devsecops-pipeline/specs/pipeline
```

- [ ] **Step 3: Criar `.gitignore`**

```gitignore
# Python
__pycache__/
*.py[cod]
.venv/
*.egg-info/

# Docker
.docker/

# Trivy cache
.trivy/

# Semgrep
.semgrep_cache/

# OS / editor
.DS_Store
.idea/
.vscode/
*.swp

# Environment
.env
.env.*

# Claude tooling
.claude/
```

- [ ] **Step 4: Inicializar OpenSpec**

```bash
cd /home/fabio/DevOps/Projetos/Portifolio/projeto-04-devsecops-pipeline
~/.local/bin/openspec init --tools claude 2>/dev/null || true
~/.local/bin/openspec new change "devsecops-pipeline" 2>/dev/null || true
```

- [ ] **Step 5: Criar `openspec/changes/devsecops-pipeline/proposal.md`**

```markdown
# Proposal: DevSecOps Pipeline com GitHub Actions

## Visão Geral

Pipeline de segurança automatizado com 4 scanners em paralelo (Gitleaks,
Semgrep, Trivy, Checkov) sobre uma API Python com vulnerabilidades intencionais
para demonstração em portfólio.

## Stack

- GitHub Actions
- Gitleaks v8 (secrets)
- Semgrep OSS (SAST)
- Trivy (container + deps)
- Checkov (IaC)
- Python / FastAPI (app-alvo)

## Objetivos

- Demonstrar pipeline DevSecOps real com jobs paralelos
- Mostrar security gate bloqueando builds com findings críticos
- Incluir vulnerabilidades intencionais documentadas para demo
```

- [ ] **Step 6: Criar `openspec/changes/devsecops-pipeline/specs/pipeline/spec.md`**

```markdown
### Requirement: parallel-jobs

O workflow SHALL ter exatamente 5 jobs: gitleaks, semgrep, trivy, checkov, security-gate.
Os 4 primeiros jobs SHALL rodar em paralelo (sem dependência entre si).

### Requirement: security-gate

security-gate SHALL usar `needs: [gitleaks, semgrep, trivy, checkov]` e `if: always()`.
SHALL falhar se qualquer job upstream não for "success".

### Requirement: fail-on-critical

Trivy SHALL falhar em CVE CRITICAL ou HIGH.
Semgrep SHALL falhar em findings ERROR severity.
Checkov SHALL falhar em checks CRITICAL.

### Requirement: intentional-vulns

O repositório SHALL conter vulnerabilidades intencionais documentadas:
- Pillow==9.0.0 (CVE HIGH) em requirements.txt
- eval() em app/main.py detectado pelo Semgrep
- Container rodando como root detectado pelo Checkov
```

- [ ] **Step 7: Commit inicial**

```bash
git add .
git commit -m "chore: initialize project structure and openspec"
```

---

## Task 2: Aplicação Python

**Files:**
- Create: `app/main.py`
- Create: `app/requirements.txt`
- Create: `Dockerfile`
- Create: `.dockerignore`

- [ ] **Step 1: Criar `app/requirements.txt`**

```txt
fastapi==0.111.0
uvicorn==0.29.0
requests==2.31.0
Pillow==9.0.0
```

`Pillow==9.0.0` tem CVE-2022-45198 (HIGH) e CVE-2022-45199 (HIGH) — intencional para o Trivy detectar.

- [ ] **Step 2: Criar `app/main.py`**

```python
from fastapi import FastAPI

app = FastAPI(title="DevSecOps Demo API")

ITEMS = [
    {"id": 1, "name": "item-alpha"},
    {"id": 2, "name": "item-beta"},
    {"id": 3, "name": "item-gamma"},
]


@app.get("/health")
def health():
    return {"status": "ok"}


@app.get("/items")
def list_items():
    return {"items": ITEMS}


# INTENTIONAL: demonstra detecção de eval() pelo Semgrep (regra dangerous-eval)
def dangerous_eval(expression: str):
    return eval(expression)  # noqa: S307 - intencional para demo de segurança
```

- [ ] **Step 3: Criar `Dockerfile`**

```dockerfile
FROM python:3.11-slim

WORKDIR /app

COPY app/requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY app/ .

EXPOSE 8000

# INTENTIONAL: rodando como root — Checkov vai detectar CKV_DOCKER_2
CMD ["uvicorn", "main:app", "--host", "0.0.0.0", "--port", "8000"]
```

- [ ] **Step 4: Criar `.dockerignore`**

```dockerignore
.git/
.github/
__pycache__/
*.pyc
.env
.env.*
.venv/
.semgrep/
docs/
scripts/
openspec/
README.md
```

- [ ] **Step 5: Validar que o Dockerfile faz build**

```bash
cd /home/fabio/DevOps/Projetos/Portifolio/projeto-04-devsecops-pipeline
docker build -t devsecops-demo:test . 2>&1 | tail -5
```

Expected: `Successfully built` ou `naming to docker.io/library/devsecops-demo:test`

- [ ] **Step 6: Validar que a app sobe**

```bash
docker run --rm -d -p 8001:8000 --name devsecops-test devsecops-demo:test
sleep 3
curl -sf http://localhost:8001/health && echo "" && curl -sf http://localhost:8001/items
docker stop devsecops-test
```

Expected:
```
{"status":"ok"}
{"items":[{"id":1,"name":"item-alpha"},{"id":2,"name":"item-beta"},{"id":3,"name":"item-gamma"}]}
```

- [ ] **Step 7: Commit**

```bash
git add app/ Dockerfile .dockerignore
git commit -m "feat: add FastAPI app with intentional vulnerabilities for security demo"
```

---

## Task 3: Semgrep Custom Rule

**Files:**
- Create: `.semgrep/rules.yml`

- [ ] **Step 1: Criar `.semgrep/rules.yml`**

```yaml
rules:
  - id: dangerous-eval
    pattern: eval(...)
    message: >
      Uso de eval() é perigoso — permite execução de código arbitrário.
      Use ast.literal_eval() para avaliar expressões seguras.
    languages: [python]
    severity: ERROR
    metadata:
      category: security
      cwe: "CWE-95: Improper Neutralization of Directives in Dynamically Evaluated Code"
      confidence: HIGH
```

- [ ] **Step 2: Validar que a regra detecta o eval() na app**

```bash
cd /home/fabio/DevOps/Projetos/Portifolio/projeto-04-devsecops-pipeline
docker run --rm -v "$(pwd):/src" semgrep/semgrep:latest \
  semgrep --config /src/.semgrep/rules.yml /src/app/ 2>&1 | grep -E "dangerous-eval|found|Finding"
```

Expected: linha contendo `dangerous-eval` e `app/main.py`

Se Docker não estiver disponível, pular este step — a validação acontece no GitHub Actions.

- [ ] **Step 3: Commit**

```bash
git add .semgrep/rules.yml
git commit -m "feat: add Semgrep custom rule for eval() detection"
```

---

## Task 4: GitHub Actions Workflow

**Files:**
- Create: `.github/workflows/security.yml`

- [ ] **Step 1: Criar `.github/workflows/security.yml`**

```yaml
name: DevSecOps Security Pipeline

on:
  push:
    branches: [main]

jobs:
  gitleaks:
    name: Secret Scanning (Gitleaks)
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          fetch-depth: 0
      - uses: gitleaks/gitleaks-action@v2
        env:
          GITHUB_TOKEN: ${{ secrets.GITHUB_TOKEN }}

  semgrep:
    name: SAST (Semgrep)
    runs-on: ubuntu-latest
    container:
      image: semgrep/semgrep
    steps:
      - uses: actions/checkout@v4
      - name: Run Semgrep
        run: |
          semgrep \
            --config p/python \
            --config .semgrep/rules.yml \
            --severity ERROR \
            --error \
            --json-output=semgrep-results.json \
            app/ || true
          if [ -f semgrep-results.json ]; then
            python3 -c "
          import json, sys
          data = json.load(open('semgrep-results.json'))
          results = data.get('results', [])
          if results:
              print(f'Semgrep found {len(results)} finding(s):')
              for r in results:
                  print(f'  [{r[\"extra\"][\"severity\"]}] {r[\"check_id\"]} at {r[\"path\"]}:{r[\"start\"][\"line\"]}')
              sys.exit(1)
          else:
              print('Semgrep: no findings')
          "
          fi

  trivy:
    name: Vulnerability Scan (Trivy)
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - name: Build Docker image
        run: docker build -t devsecops-demo:${{ github.sha }} .
      - name: Scan Docker image
        uses: aquasecurity/trivy-action@master
        with:
          image-ref: devsecops-demo:${{ github.sha }}
          format: table
          exit-code: '1'
          ignore-unfixed: true
          severity: CRITICAL,HIGH
      - name: Scan requirements.txt
        uses: aquasecurity/trivy-action@master
        with:
          scan-type: fs
          scan-ref: app/requirements.txt
          format: table
          exit-code: '1'
          severity: CRITICAL,HIGH

  checkov:
    name: IaC Security (Checkov)
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - name: Run Checkov on Dockerfile
        uses: bridgecrewio/checkov-action@master
        with:
          file: Dockerfile
          framework: dockerfile
          soft_fail: false
          output_format: cli

  security-gate:
    name: Security Gate
    runs-on: ubuntu-latest
    needs: [gitleaks, semgrep, trivy, checkov]
    if: always()
    steps:
      - name: Evaluate security results
        run: |
          echo "Security scan results:"
          echo "  gitleaks : ${{ needs.gitleaks.result }}"
          echo "  semgrep  : ${{ needs.semgrep.result }}"
          echo "  trivy    : ${{ needs.trivy.result }}"
          echo "  checkov  : ${{ needs.checkov.result }}"
          echo ""
          if [[ "${{ needs.gitleaks.result }}" != "success" ]] || \
             [[ "${{ needs.semgrep.result }}"  != "success" ]] || \
             [[ "${{ needs.trivy.result }}"    != "success" ]] || \
             [[ "${{ needs.checkov.result }}"  != "success" ]]; then
            echo "SECURITY GATE: FAILED — one or more security checks did not pass."
            echo "See individual job logs for details."
            echo "Note: this repository contains intentional vulnerabilities for demo purposes."
            exit 1
          fi
          echo "SECURITY GATE: PASSED"
```

- [ ] **Step 2: Validar sintaxe YAML**

```bash
python3 -c "
import yaml
content = open('.github/workflows/security.yml').read()
data = yaml.safe_load(content)
jobs = list(data['jobs'].keys())
assert set(jobs) == {'gitleaks', 'semgrep', 'trivy', 'checkov', 'security-gate'}, f'Jobs incorretos: {jobs}'
gate = data['jobs']['security-gate']
assert gate['if'] == 'always()', 'security-gate precisa de if: always()'
assert set(gate['needs']) == {'gitleaks', 'semgrep', 'trivy', 'checkov'}, 'needs incorreto'
print('OK: 5 jobs presentes')
print(f'OK: jobs = {jobs}')
print('OK: security-gate com if: always() e needs corretos')
print('WORKFLOW VALID')
"
```

Expected: 4 linhas `OK:` + `WORKFLOW VALID`

- [ ] **Step 3: Commit**

```bash
git add .github/workflows/security.yml
git commit -m "feat: add GitHub Actions DevSecOps pipeline with 5 parallel security jobs"
```

---

## Task 5: Setup Script

**Files:**
- Create: `scripts/setup.sh`

- [ ] **Step 1: Criar `scripts/setup.sh`**

```bash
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
  if eval "$cmd" > /tmp/${name}-output.txt 2>&1; then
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
```

- [ ] **Step 2: Tornar executável e validar sintaxe**

```bash
chmod +x scripts/setup.sh
bash -n scripts/setup.sh && echo "SYNTAX OK"
```

Expected: `SYNTAX OK`

- [ ] **Step 3: Verificar seções obrigatórias**

```bash
python3 -c "
content = open('scripts/setup.sh').read()
checks = [
    ('dependency check', 'command -v'),
    ('trivy install', 'Trivy'),
    ('semgrep install', 'Semgrep'),
    ('gitleaks install', 'Gitleaks'),
    ('checkov install', 'Checkov'),
    ('gitleaks run', 'gitleaks detect'),
    ('semgrep run', 'semgrep --config'),
    ('trivy run', 'trivy image'),
    ('checkov run', 'checkov -f'),
    ('summary', 'Resumo'),
]
for name, pattern in checks:
    assert pattern in content, f'MISSING: {name}'
    print(f'OK: {name}')
print('ALL CHECKS PASSED')
"
```

Expected: 10 linhas `OK:` + `ALL CHECKS PASSED`

- [ ] **Step 4: Commit**

```bash
git add scripts/setup.sh
git commit -m "feat: add idempotent local security scan script"
```

---

## Task 6: Documentação

**Files:**
- Create: `docs/findings-example.md`
- Create: `README.md`

- [ ] **Step 1: Criar `docs/findings-example.md`**

```markdown
# Expected Security Findings

Este repositório contém **vulnerabilidades intencionais** para demonstrar
os scanners de segurança em ação. Os findings abaixo são esperados e documentados.

---

## Trivy — CVEs em Dependencies

**Arquivo:** `app/requirements.txt`
**Pacote:** `Pillow==9.0.0`

| CVE | Severity | Description |
|-----|----------|-------------|
| CVE-2022-45198 | HIGH | Uncontrolled Resource Consumption in Pillow |
| CVE-2022-45199 | HIGH | DoS via crafted font file in Pillow |

**Por que está aqui:** Demonstra que o Trivy detecta CVEs em dependências Python
diretamente do `requirements.txt` sem precisar executar a aplicação.

**Como corrigir:** `Pillow>=9.3.0`

---

## Semgrep — Uso Perigoso de eval()

**Arquivo:** `app/main.py`
**Regra:** `dangerous-eval` (`.semgrep/rules.yml`)

```
app/main.py:19: dangerous-eval
  def dangerous_eval(expression: str):
      return eval(expression)
```

**Por que está aqui:** Demonstra detecção de SAST com regra customizada.
O `eval()` em Python executa código arbitrário — vulnerabilidade real de injeção de código.

**Como corrigir:** Substituir por `ast.literal_eval()` para expressões seguras.

---

## Checkov — Container Rodando como Root

**Arquivo:** `Dockerfile`
**Check:** `CKV_DOCKER_2` — Ensure that non-root user exists in Dockerfile

```
Check: CKV_DOCKER_2: "Ensure that non-root user exists in Dockerfile"
FAILED for resource: Dockerfile
```

**Por que está aqui:** Demonstra que o Checkov detecta más práticas de segurança
em Dockerfiles. Rodar como root aumenta a superfície de ataque em caso de
container escape.

**Como corrigir:**
```dockerfile
RUN adduser --disabled-password --gecos "" appuser
USER appuser
```

---

## Gitleaks — Sem Findings (Esperado)

O repositório não contém secrets reais. O Gitleaks passa sem findings —
demonstrando que o repo está limpo de credenciais e tokens.
```

- [ ] **Step 2: Criar `README.md`**

```markdown
# DevSecOps Pipeline

Pipeline de segurança automatizado com GitHub Actions integrando 4 ferramentas
de análise em paralelo com um security gate que bloqueia builds com findings críticos.

## Pipeline

```
push → main
         │
    ┌────┴──────────────────────────────────┐
    │              (paralelo)               │
    ▼          ▼           ▼          ▼
 gitleaks   semgrep      trivy     checkov
 (secrets)  (SAST)   (container    (IaC)
                      + deps)
    └────┬──────────────────────────────────┘
         ▼
   security-gate
   (falha se qualquer scanner encontrar findings críticos)
```

## Ferramentas

| Job | Ferramenta | O que escaneia | Falha em |
|-----|-----------|----------------|----------|
| `gitleaks` | [Gitleaks v8](https://github.com/gitleaks/gitleaks) | Secrets no histórico git | Qualquer secret |
| `semgrep` | [Semgrep OSS](https://semgrep.dev) | Código Python + regras customizadas | Findings ERROR |
| `trivy` | [Trivy](https://trivy.dev) | Imagem Docker + requirements.txt | CVE CRITICAL/HIGH |
| `checkov` | [Checkov](https://www.checkov.io) | Dockerfile | Checks CRITICAL |
| `security-gate` | — | Agrega resultados | Qualquer upstream falhou |

## Findings Intencionais

> **Este repositório falha intencionalmente para demonstrar os scanners em ação.**

O código contém vulnerabilidades propositais documentadas:

- **Trivy:** `Pillow==9.0.0` com CVE-2022-45198/45199 (HIGH)
- **Semgrep:** `eval()` em `app/main.py` detectado pela regra customizada
- **Checkov:** Dockerfile executa como root (CKV_DOCKER_2)
- **Gitleaks:** ✅ Nenhum finding — repo limpo de secrets

Ver [`docs/findings-example.md`](docs/findings-example.md) para detalhes de cada finding.

## Pré-requisitos

- [Docker](https://docs.docker.com/get-docker/) >= 20.10
- Python 3.8+
- pip

## Rodar Localmente

```bash
git clone https://github.com/fabioaragao/devsecops-pipeline
cd devsecops-pipeline
./scripts/setup.sh
```

O script instala automaticamente Trivy, Semgrep, Gitleaks e Checkov (se ausentes)
e roda todos os scans contra o código local.

## Ver no GitHub Actions

Após um push para `main`, navegue até a aba **Actions** para ver os 5 jobs
rodando em paralelo com o grafo de dependências.

## Estrutura

```
.
├── app/
│   ├── main.py              # FastAPI com eval() intencional
│   └── requirements.txt     # Pillow 9.0.0 vulnerável
├── Dockerfile               # Roda como root (intencional)
├── .semgrep/
│   └── rules.yml            # Regra customizada: eval()
├── .github/
│   └── workflows/
│       └── security.yml     # Pipeline com 5 jobs
├── scripts/
│   └── setup.sh             # Scans locais
└── docs/
    └── findings-example.md  # Findings esperados documentados
```

## Corrigindo as Vulnerabilidades

Para ver o pipeline passar (todos os jobs verdes):

1. Atualizar `app/requirements.txt`: `Pillow>=9.3.0`
2. Remover `dangerous_eval()` de `app/main.py`
3. Adicionar usuário não-root no `Dockerfile`:
   ```dockerfile
   RUN adduser --disabled-password --gecos "" appuser
   USER appuser
   ```
```

- [ ] **Step 3: Validar arquivos**

```bash
python3 -c "
files = ['docs/findings-example.md', 'README.md']
for f in files:
    lines = open(f).readlines()
    assert len(lines) > 20, f'TOO SHORT: {f} ({len(lines)} lines)'
    print(f'OK: {f} ({len(lines)} lines)')
print('DOCS OK')
"
```

Expected: 2 linhas `OK:` + `DOCS OK`

- [ ] **Step 4: Commit**

```bash
git add docs/findings-example.md README.md
git commit -m "docs: add README and findings documentation"
```

---

## Task 7: GitHub Push + Cleanup

**Pré-condição:** Todo o código commitado localmente.

- [ ] **Step 1: Criar repositório GitHub e push**

```bash
export GITHUB_TOKEN="${GITHUB_PERSONAL_ACCESS_TOKEN}"
gh repo create devsecops-pipeline \
  --public \
  --description "DevSecOps pipeline com GitHub Actions: Gitleaks + Semgrep + Trivy + Checkov em paralelo com security gate" \
  --source=. \
  --remote=origin \
  --push
```

Se o repo já existir ou SSH falhar:
```bash
git remote add origin https://github.com/fabioaragao/devsecops-pipeline.git 2>/dev/null || \
  git remote set-url origin https://github.com/fabioaragao/devsecops-pipeline.git
git remote set-url origin "https://${GITHUB_PERSONAL_ACCESS_TOKEN}@github.com/fabioaragao/devsecops-pipeline.git"
git push -u origin master:main
git remote set-url origin "https://github.com/fabioaragao/devsecops-pipeline.git"
```

- [ ] **Step 2: Adicionar topics**

```bash
export GITHUB_TOKEN="${GITHUB_PERSONAL_ACCESS_TOKEN}"
gh repo edit fabioaragao/devsecops-pipeline \
  --add-topic devsecops \
  --add-topic github-actions \
  --add-topic trivy \
  --add-topic semgrep \
  --add-topic gitleaks \
  --add-topic checkov \
  --add-topic security \
  --add-topic portfolio \
  --add-topic devops
```

- [ ] **Step 3: Limpar remote URL**

```bash
git remote set-url origin https://github.com/fabioaragao/devsecops-pipeline.git
git remote -v
```

Expected: URL sem token.

- [ ] **Step 4: Verificar repositório no GitHub**

```bash
export GITHUB_TOKEN="${GITHUB_PERSONAL_ACCESS_TOKEN}"
gh repo view fabioaragao/devsecops-pipeline --json name,description,topics,visibility \
  | python3 -m json.tool
```

Expected: `"visibility": "PUBLIC"`, description preenchida, 9 topics.

- [ ] **Step 5: Verificar histórico de commits**

```bash
git log --oneline
```

Expected: 7 commits — init, app, semgrep, workflow, setup, docs, e possíveis fixes.

---

## Self-Review — Cobertura de Specs

| Requisito | Task que implementa |
|-----------|-------------------|
| 5 jobs: gitleaks, semgrep, trivy, checkov, security-gate | T4 |
| 4 jobs paralelos (sem dependência entre si) | T4 (sem `needs` nos 4 primeiros) |
| security-gate com `needs: [...]` e `if: always()` | T4 (validado no Step 2) |
| Trivy falha em CRITICAL/HIGH | T4 (`exit-code: '1'`, `severity: CRITICAL,HIGH`) |
| Semgrep falha em ERROR | T4 (`--severity ERROR --error`) |
| Checkov falha em CRITICAL | T4 (`soft_fail: false`) |
| app/main.py com /health e /items | T2 |
| requirements.txt com Pillow==9.0.0 (vuln intencional) | T2 |
| Dockerfile funcional | T2 (validado com docker build + run) |
| .semgrep/rules.yml detecta eval() | T3 |
| setup.sh idempotente com dependency check | T5 |
| setup.sh roda todos os 4 scanners | T5 |
| docs/findings-example.md documentando vulns | T6 |
| README com arquitetura e uso | T6 |
| GitHub push + topics | T7 |
