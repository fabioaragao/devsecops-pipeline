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
