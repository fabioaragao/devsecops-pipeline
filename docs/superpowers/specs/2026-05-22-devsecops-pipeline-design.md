# DevSecOps Pipeline — Design Document

**Data:** 2026-05-22
**Projeto:** projeto-04-devsecops-pipeline
**Abordagem:** GitHub Actions com jobs paralelos + security gate

---

## Objetivo

Demonstrar um pipeline DevSecOps profissional com GitHub Actions, integrando quatro ferramentas de segurança em jobs paralelos com um gate final que bloqueia o merge em caso de findings críticos. O repositório inclui uma aplicação Python (FastAPI) propositalmente simples — o foco é o pipeline, não a aplicação.

---

## Arquitetura

```
push → main
         │
    ┌────┴──────────────────────────────────┐
    │              (paralelo)               │
    ▼          ▼           ▼          ▼     │
 gitleaks   semgrep      trivy     checkov  │
 (secrets)  (SAST)   (container    (IaC)   │
                      + deps)              │
    └────┬──────────────────────────────────┘
         │  needs: [gitleaks, semgrep, trivy, checkov]
         ▼
   security-gate
   (falha se qualquer job acima falhou)
```

**Trigger:** `push` para branch `main`

---

## Estrutura de Repositório

```
projeto-04-devsecops-pipeline/
├── app/
│   ├── main.py              ← FastAPI com GET /health e GET /items
│   └── requirements.txt     ← deps com versão vulnerável intencional (requests<2.32)
├── Dockerfile               ← imagem python:3.11-slim
├── .dockerignore
├── .github/
│   └── workflows/
│       └── security.yml     ← pipeline com 4 jobs paralelos + security-gate
├── .semgrep/
│   └── rules.yml            ← regra customizada: detecta uso de eval()
├── scripts/
│   └── setup.sh             ← instala ferramentas e roda scans localmente
├── docs/
│   ├── superpowers/specs/   ← este arquivo
│   └── findings-example.md  ← output real dos findings para o README
└── README.md
```

---

## Aplicação de Exemplo

### `app/main.py`

FastAPI mínima com dois endpoints:
- `GET /health` → `{"status": "ok"}`
- `GET /items` → lista hardcoded de items

Inclui propositalmente um `eval()` em código comentado para o Semgrep detectar.

### `app/requirements.txt`

```
fastapi==0.111.0
uvicorn==0.29.0
requests==2.28.0   # versão vulnerável intencional — CVE demonstrado pelo Trivy
```

A versão antiga de `requests` tem CVEs conhecidos. O README documenta isso como "demonstração intencional" do scanner.

### `Dockerfile`

```dockerfile
FROM python:3.11-slim
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY app/ .
EXPOSE 8000
CMD ["uvicorn", "main:app", "--host", "0.0.0.0", "--port", "8000"]
```

Inclui intencionalmente ausência de usuário não-root — Checkov vai detectar como finding.

---

## Pipeline: `security.yml`

### Jobs

| Job | Ferramenta | Versão | O que escaneia | Falha em |
|-----|-----------|--------|----------------|----------|
| `gitleaks` | Gitleaks | v8 (action) | Histórico git completo | Qualquer secret detectado |
| `semgrep` | Semgrep OSS | latest (action) | `app/` com ruleset `p/python` + `.semgrep/rules.yml` | Findings HIGH+ |
| `trivy` | Trivy | latest (action) | Imagem Docker + filesystem `requirements.txt` | CVE CRITICAL ou HIGH |
| `checkov` | Checkov | latest (action) | `Dockerfile` | Checks CRITICAL |
| `security-gate` | — | — | Agrega resultado dos 4 jobs | Se qualquer upstream falhou |

### Configuração do `security-gate`

```yaml
security-gate:
  needs: [gitleaks, semgrep, trivy, checkov]
  if: always()
  runs-on: ubuntu-latest
  steps:
    - name: Check all security jobs passed
      run: |
        if [[ "${{ needs.gitleaks.result }}" != "success" ]] || \
           [[ "${{ needs.semgrep.result }}"  != "success" ]] || \
           [[ "${{ needs.trivy.result }}"    != "success" ]] || \
           [[ "${{ needs.checkov.result }}"  != "success" ]]; then
          echo "Security gate FAILED"
          exit 1
        fi
        echo "All security checks passed"
```

---

## Semgrep: Regra Customizada

### `.semgrep/rules.yml`

```yaml
rules:
  - id: dangerous-eval
    pattern: eval(...)
    message: "Uso de eval() é perigoso — pode executar código arbitrário"
    languages: [python]
    severity: ERROR
```

Esta regra demonstra como equipes adicionam políticas de segurança customizadas além dos rulesets oficiais.

---

## `scripts/setup.sh`

Idempotente, mesmo padrão dos projetos anteriores:

1. Verifica dependências: `docker`, `python3`
2. Instala Trivy via script oficial se ausente
3. Instala Semgrep via pip se ausente
4. Instala Gitleaks via curl se ausente
5. Instala Checkov via pip se ausente
6. Roda cada ferramenta localmente:
   - `gitleaks detect --source . --no-git`
   - `semgrep --config p/python --config .semgrep/rules.yml app/`
   - `docker build -t devsecops-demo . && trivy image devsecops-demo`
   - `trivy fs --scanners vuln requirements.txt` (sem Docker)
   - `checkov -f Dockerfile`
7. Exibe resumo dos findings

---

## `docs/findings-example.md`

Documenta os findings **esperados** com output real das ferramentas:

- **Trivy:** CVE na versão antiga de `requests` — intencional para demonstração
- **Semgrep:** `dangerous-eval` detectado no `app/main.py` — intencional
- **Checkov:** `CKV_DOCKER_2` — container rodando como root — intencional
- **Gitleaks:** nenhum finding (repo limpo de secrets)

O README referencia este arquivo e explica que os findings são propositais.

---

## Specs de Requisitos

### pipeline

- O workflow SHALL ter exatamente 5 jobs: `gitleaks`, `semgrep`, `trivy`, `checkov`, `security-gate`
- Os 4 primeiros jobs SHALL rodar em paralelo (sem dependência entre si)
- `security-gate` SHALL usar `needs: [gitleaks, semgrep, trivy, checkov]` e `if: always()`
- O pipeline SHALL falhar em findings CRITICAL/HIGH do Trivy
- O pipeline SHALL falhar em findings HIGH+ do Semgrep
- O pipeline SHALL falhar se Gitleaks detectar secrets

### app

- `app/main.py` SHALL ter endpoints `GET /health` e `GET /items`
- `requirements.txt` SHALL incluir `requests==2.28.0` como vuln intencional documentada
- O `Dockerfile` SHALL ser funcional (build sem erros)

### setup

- `setup.sh` SHALL ser idempotente e verificar dependências
- `setup.sh` SHALL permitir rodar todos os scans sem GitHub Actions

---

## GitHub

- Repositório: `devsecops-pipeline`
- Topics: `devsecops`, `github-actions`, `trivy`, `semgrep`, `gitleaks`, `checkov`, `security`, `portfolio`, `devops`

---

## Demonstração

```bash
# Clonar e rodar scans localmente
git clone https://github.com/fabioaragao/devsecops-pipeline
cd devsecops-pipeline
./scripts/setup.sh

# Ver o pipeline no GitHub Actions após push
git push origin main
# → Navegar para Actions tab e ver os 5 jobs
```
