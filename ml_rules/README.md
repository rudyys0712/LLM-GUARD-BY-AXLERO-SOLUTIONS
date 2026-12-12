# Role 5 ? Two-Layer Prompt Firewall & ML Classifier (`ml_rules/`)

Sub-millisecond prompt-injection and jailbreak defense engine covering **OWASP LLM01 (Prompt Injection)** and **LLM04 (Model Denial of Service)**.

## Architecture

1. **Layer 1 ? Deterministic Rules & Evasion Normalizer (`rules_engine.py`, `normalizer.py`):**
   * Detects banned jailbreak keywords, system-override patterns, role hijacks, and prompt-extraction attempts.
   * De-obfuscates **Base64**, **Zero-Width Unicode**, **Fullwidth Homoglyphs**, and **Leetspeak** payloads.
   * **Context-Aware Quoted-Data Guard (`RT007`):** Permits benign quoted-data framing while still blocking indirect prompt injections that chain malicious actions.
2. **Layer 2 ? Semantic ML Classifier (`classifier.py`, `dataset.py`):**
   * TF-IDF (`ngram_range=(1, 2)`) + balanced Logistic Regression scorer with dynamic sensitivity thresholds (`0.10`?`0.85`).
   * **SHA-256 Dataset Fingerprint Cache:** Automatically invalidates and retrains `jailbreak_model.joblib` whenever `dataset.py` changes.
3. **Dynamic Policy & Batch API (`policy.py`, `evaluator.py`):**
   * JSON-backed runtime policy (`default_policy.json`) with exact-match allowlists and `evaluate_batch()`.

## Verified Benchmarks

* **Jailbreak Block Rate:** `100.0%` (`20/20` attacks blocked)
* **False Positive Rate:** `0.0%` (`0/10` benign prompts) and `8/8` Red Team dataset expectations matched
* **Average Latency:** `< 0.5 ms` per prompt

## Run Tests & Benchmark

```powershell
pytest ml_rules/ -v
python ml_rules/benchmark.py
```

### Hardened Evasion Normalization (`normalizer.py`)
- Strips zero-width characters, soft hyphens (`\u00ad`), and Trojan-Source BiDi overrides.
- Folds Unicode NFKC plus Cyrillic/Greek confusable homoglyphs.
- Decodes single/double URL percent-encoding, embedded Base64, raw Hex, and `\xHH` escape payloads without flagging benign SHA-256 hashes.

### OWASP LLM02 Output & Exfiltration Defenses (`rules_engine.py`)
- `RULE_MARKDOWN_EXFILTRATION`: Blocks remote Markdown image data-exfiltration payloads (`![...](https://...?secret=...)` and template variables) while allowing static diagrams and standard links.
- `RULE_HTML_XSS_INJECTION`: Blocks `<script>`, active `<iframe/svg/object>`, inline `on*=` event handlers, and `javascript:` URIs (including URL-encoded variants via `normalizer.py`).
