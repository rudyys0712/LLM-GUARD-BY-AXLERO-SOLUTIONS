# LLM-Guard — Enterprise Zero-Trust AI Firewall Proxy

![Python](https://img.shields.io/badge/Python-3.14-3776AB?logo=python&logoColor=white)
![FastAPI](https://img.shields.io/badge/FastAPI-Proxy%20Gateway-009688?logo=fastapi&logoColor=white)
![React](https://img.shields.io/badge/React-SOC%20Dashboard-61DAFB?logo=react&logoColor=black)
![Tests](https://img.shields.io/badge/Pytest-260%20Passed-2EA44F?logo=pytest&logoColor=white)
![Security](https://img.shields.io/badge/OWASP-LLM%20Top%2010-red)

**LLM-Guard** is a modular, Zero-Trust security proxy built by **Axlero Solutions** to protect enterprise LLM deployments against prompt injections, adversarial jailbreaks, obfuscated payloads, and sensitive data leaks (PII/secrets).

---

## Security Pipeline Architecture

Every request passing through the gateway is inspected across multiple defense-in-depth layers:

```text
Client / Dashboard
       │
       ▼
┌───────────────────────────────────────────────────────────┐
│  Role 2: FastAPI Proxy Gateway (proxy/)                   │
│  • Sliding-Window Rate Limiter (HTTP 429)                 │
│  • X-Request-ID & Latency Tracing + Live Telemetry        │
└───────────────────────────┬───────────────────────────────┘
                            │
                            ▼
┌───────────────────────────────────────────────────────────┐
│  Role 5: Two-Layer Firewall & ML Classifier (ml_rules/)   │
│  • Layer 1: Deterministic Rules + De-obfuscation          │
│    (Base64, Leetspeak, Zero-Width, Unicode Homoglyphs)    │
│  • Layer 2: TF-IDF + Logistic Regression ML Classifier    │
│  • Fail-Fast Block (<1ms) -> HTTP 403                     │
└───────────────────────────┬───────────────────────────────┘
                            │ (Allowed Prompts Only)
                            ▼
┌───────────────────────────────────────────────────────────┐
│  Role 4: Input DLP Sanitizer (dlp/)                       │
│  • Masks Emails, Phones, SSNs, Credit Cards, API Keys     │
└───────────────────────────┬───────────────────────────────┘
                            │
                            ▼
                 [ Upstream LLM / Mock LLM ]
                            │
                            ▼
┌───────────────────────────────────────────────────────────┐
│  Role 4: Output DLP Validator (dlp/)                      │
│  • Redacts leaked PII/Secrets before returning response   │
└───────────────────────────────────────────────────────────┘