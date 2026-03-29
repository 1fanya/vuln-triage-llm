# LLM Vulnerability Triage Tool

> Automated CVE triage using LLM prompt engineering

A Python CLI tool that automates vulnerability triage by pulling CVE data from the National Vulnerability Database (NVD), sending it through carefully engineered LLM prompts, and producing structured, actionable triage reports.

## Architecture

```
CVE ID → [NVD API] → Raw Data → [LLM Prompts] → Structured Analysis → [Report Generator] → Terminal / JSON / Markdown
```

```
vuln-triage-llm/
├── src/
│   ├── config.py          # Configuration and environment handling
│   ├── nvd_client.py      # NVD API v2.0 client with caching
│   ├── llm_client.py      # Multi-provider LLM wrapper
│   ├── prompts.py         # Prompt template management
│   ├── triage.py          # Main triage pipeline orchestrator
│   └── report.py          # Terminal, JSON, and Markdown reports
├── prompts/
│   ├── triage_system.txt      # Triage analysis prompt
│   ├── exploit_assessment.txt # Exploitation likelihood prompt
│   ├── remediation.txt        # Remediation plan prompt
│   └── executive_summary.txt  # Non-technical summary prompt
├── demo.py                # Interactive CLI demo
├── batch.py               # Batch CVE processing
└── tests/
    └── test_prompts.py    # Prompt and output validation tests
```

## Setup

### 1. Clone and install

```bash
git clone https://github.com/yourusername/vuln-triage-llm.git
cd vuln-triage-llm
pip install -r requirements.txt
```

### 2. Configure API keys

```bash
cp .env.example .env
# Edit .env and add your API key(s)
```

You need at least ONE LLM provider key:

| Provider | Key | Model |
|----------|-----|-------|
| **Anthropic** (recommended) | `ANTHROPIC_API_KEY` | claude-sonnet-4-20250514 |
| **OpenAI** (fallback) | `OPENAI_API_KEY` | gpt-4o |
| **Ollama** (offline) | None needed | llama3 |

Optional: Add an `NVD_API_KEY` for higher rate limits ([get one free](https://nvd.nist.gov/developers/request-an-api-key)).

## Usage

### Interactive Demo

```bash
python demo.py
python demo.py --provider openai  # Override provider
```

```
╔════════════════════════════════════════════════════════╗
║        LLM Vulnerability Triage Tool                  ║
║        Automated CVE Analysis & Triage                ║
╚════════════════════════════════════════════════════════╝

Commands:
  CVE-YYYY-NNNNN      Triage a specific CVE
  recent               Show recent critical CVEs
  batch FILE           Process CVEs from a file
  search KEYWORD       Search and triage by keyword
  quit                 Exit

> CVE-2024-3094

Fetching CVE data from NVD... done
Running triage analysis... done (423 tokens)
Running exploit assessment... done (312 tokens)
Generating remediation plan... done (518 tokens)
Writing executive summary... done (198 tokens)

┌─────────────────────────────────────────────────────────┐
│  CVE-2024-3094 — XZ Utils Backdoor                      │
├─────────────────────────────────────────────────────────┤
│  Priority:      🔴 CRITICAL    CVSS: 10.0              │
│  Exploitation:  ACTIVELY EXPLOITED                       │
│  Remediate:     IMMEDIATE                                │
├─────────────────────────────────────────────────────────┤
│  Impact: Backdoor in xz/liblzma allows unauthorized      │
│  remote code execution via SSH on affected systems.      │
├─────────────────────────────────────────────────────────┤
│  Recommended Actions:                                     │
│  1. Downgrade xz-utils to 5.4.x immediately              │
│  2. Audit systems for indicators of compromise            │
│  3. Review SSH logs for anomalous connections             │
└─────────────────────────────────────────────────────────┘

Report saved to reports/CVE-2024-3094_2026-03-29.json
Report saved to reports/CVE-2024-3094_2026-03-29.md
```

### Batch Processing

```bash
# Create a file with CVE IDs (one per line)
echo "CVE-2024-3094" > cves.txt
echo "CVE-2023-44487" >> cves.txt
echo "CVE-2024-21762" >> cves.txt

# Run batch triage
python batch.py cves.txt
python batch.py cves.txt --output reports/my_batch.md
```

### Search by Keyword

In the interactive demo:
```
> search log4j
```

## Prompt Engineering Methodology

### Why Low Temperature (0.2)

All LLM calls use `temperature=0.2` to ensure **consistent, repeatable** triage outputs. Running the same CVE through the tool multiple times should produce the same priority rating. Higher temperatures introduce randomness that is unacceptable in security operations where triage decisions must be defensible.

### Why JSON-Structured Outputs

Structured JSON outputs enable:
- **Machine parsing** — Reports can be ingested by ticketing systems (Jira, ServiceNow)
- **Validation** — Required fields can be verified programmatically
- **Consistency** — Enforces the same analysis framework for every CVE
- **Comparison** — Batch results can be sorted and filtered by priority

### Prompt Design Principles

1. **Role-based system prompts** — Each prompt assigns a specific expert role (vulnerability analyst, threat intelligence analyst, security engineer, communications specialist)
2. **Explicit output schemas** — Every prompt specifies the exact JSON structure expected
3. **Separation of concerns** — Four independent prompts cover triage, exploitation, remediation, and executive communication
4. **Guard rails** — System prompts instruct "Do not include commentary outside the JSON structure" to prevent parsing failures

### Limitations and Failure Modes

- **Knowledge cutoff** — LLMs may not know about very recent CVEs or exploits
- **Hallucination risk** — The LLM may fabricate exploitation details; always cross-reference CISA KEV
- **Token limits** — CVEs with many references or complex descriptions may be truncated
- **Rate limiting** — NVD API limits to 5 requests per 30 seconds without an API key

## Testing

```bash
python -m pytest tests/ -v
```

Tests validate prompt loading, JSON schema completeness, edge case handling, and parser robustness — all without live API calls.

## License

MIT
