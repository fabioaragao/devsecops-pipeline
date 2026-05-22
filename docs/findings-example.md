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
