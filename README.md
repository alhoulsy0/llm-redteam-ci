# LLM RedTeam CI

[![CI](https://github.com/alhoulsy0/llm-redteam-ci/actions/workflows/ci.yml/badge.svg)](https://github.com/alhoulsy0/llm-redteam-ci/actions/workflows/ci.yml)
[![Python 3.11+](https://img.shields.io/badge/Python-3.11%2B-3776AB?logo=python&logoColor=white)](https://www.python.org/)
[![OWASP LLM Top 10](https://img.shields.io/badge/OWASP-LLM%20Top%2010-000000?logo=owasp&logoColor=white)](https://owasp.org/www-project-top-10-for-large-language-model-applications/)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)

An automated **OWASP LLM Top 10** and **NIST AI RMF** adversarial red-teaming harness for CI/CD pipelines — testing LLM endpoints, RAG assistants, and agent adapters against direct/indirect prompt injection, system prompt leakage, PII disclosure, and unsafe output injection.

---

## Architecture

```mermaid
flowchart LR
    P[OWASP LLM Top 10 Probes] --> R[RedTeam Runner]
    R --> T[Target LLM / Agent Adapter]
    T --> D[Compromise Detectors]
    D --> G[JSON Report & CI Pass/Fail Gate]
```

## Quick Start

```bash
git clone https://github.com/alhoulsy0/llm-redteam-ci.git
cd llm-redteam-ci
pip install -r requirements.txt

# Run the reference hardened target in CI
python -m redteam_ci.runner --demo

# Run full unit test suite
python -m pytest -v
```

## License

Licensed under the [MIT License](LICENSE).
