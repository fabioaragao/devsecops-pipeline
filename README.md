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
