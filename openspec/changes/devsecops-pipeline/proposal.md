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
