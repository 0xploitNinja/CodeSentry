"""
CodeSentry - AI-Powered Deep Analysis Engine (Two-Pass Architecture)
By: 0xploitNinja
Multi-provider: Anthropic, OpenAI, Google Gemini, Mistral, Ollama, OpenAI-compatible

Pass 1: Static scan (handled by scanner.py)
Pass 2a: AI quick triage on ALL source files — finds vulns patterns missed
Pass 2b: AI deep validation on flagged files — confirms/rejects static findings
"""

import json
import os
import re
from dataclasses import dataclass
from typing import Optional


SYSTEM_PROMPT = """You are CodeSentry, an expert security code reviewer. Analyze code for security vulnerabilities against:

1. OWASP Top 10 2021 (Web): A01-A10
2. OWASP Mobile Top 10: M01-M10
3. OWASP Top 10 for LLM/AI Applications: LLM01-LLM10
4. ASVS 5.0 (Application Security Verification Standard)
5. MASVS (Mobile Application Security Verification Standard)
6. AISVS (AI Security Verification Standard)

For each vulnerability found, respond with a JSON array. Each finding:
{
    "name": "Vulnerability name",
    "severity": "Critical|High|Medium|Low|Informational",
    "confidence": "High|Medium|Low",
    "cwe": "CWE-XXX",
    "description": "What the vulnerability is",
    "impact": "What could happen if exploited",
    "remediation": "How to fix it",
    "remediation_verification": "How to verify the fix",
    "secure_example": "Secure code example",
    "line_number": <approximate line number>,
    "owasp_web": "A0X:2021 - Category Name" or null,
    "owasp_mobile": "M0X - Category Name" or null,
    "owasp_ai": "LLM0X - Category Name" or null,
    "asvs": "VX.X.X - Requirement" or null,
    "masvs": "MASVS-CATEGORY-X" or null,
    "aisvs": "AISVS-X.X - Requirement" or null
}

Focus on real, exploitable vulnerabilities. No false positives.
If nothing found, return: []
Return ONLY the JSON array."""

TRIAGE_PROMPT = """Quick security triage of this file. Look for vulnerabilities that pattern-based scanners would miss:
- Business logic flaws (auth bypass, race conditions, privilege escalation)
- Insecure data flow across functions
- Missing security controls (no rate limiting, no input validation on critical paths)
- Hardcoded secrets or credentials in non-obvious forms
- Insecure configurations
- AI/LLM specific issues (prompt injection, insecure output handling)

File: {file_path}
Language: {language}

```{language}
{code}
```

Return a JSON array of findings. Only report real vulnerabilities with HIGH confidence.
If the file is clean, return: []"""

DEEP_PROMPT = """Deep security analysis. Validate these static analysis findings AND find anything else:

File: {file_path}
Language: {language}

STATIC ANALYSIS FINDINGS TO VALIDATE:
{findings_summary}

For each static finding, determine:
- "confirmed" = real vulnerability, exploitable
- "false_positive" = not actually dangerous in this context
- "needs_review" = unclear, human should check

CODE:
```{language}
{code}
```

Return a JSON array with:
1. Each static finding with a "verdict" field: "confirmed", "false_positive", or "needs_review"
2. Any NEW vulnerabilities the static scanner missed (without "verdict" field)

Include the original finding name in a "static_name" field for findings you're validating."""


# High-risk file name patterns that deserve AI triage even without static findings
HIGH_RISK_PATTERNS = [
    r'(?:auth|login|signin|signup|register|password|credential|token|session)',
    r'(?:admin|superuser|privilege|permission|rbac|acl|role)',
    r'(?:payment|billing|transaction|transfer|wallet|checkout|stripe|paypal)',
    r'(?:api|endpoint|route|controller|handler|middleware|interceptor)',
    r'(?:config|settings|env|secret|key|cert|credential)',
    r'(?:crypto|encrypt|decrypt|hash|sign|verify|jwt|oauth)',
    r'(?:upload|download|file|storage|s3|blob)',
    r'(?:sql|query|database|db|model|migration|orm)',
    r'(?:serialize|deserialize|pickle|marshal|yaml)',
    r'(?:exec|eval|system|subprocess|command|shell|spawn)',
    r'(?:llm|openai|anthropic|gemini|prompt|agent|tool_call)',
]


@dataclass
class AIProvider:
    name: str
    api_key: str = ""
    model: str = ""
    base_url: str = ""


class AIAnalyzer:
    """Two-pass AI analysis engine."""

    DEFAULT_MODELS = {
        "anthropic": "claude-sonnet-4-20250514",
        "openai": "gpt-4o",
        "gemini": "gemini-2.0-flash",
        "mistral": "mistral-large-latest",
        "ollama": "llama3.1",
        "openai_compatible": "gpt-4o",
    }

    def __init__(self, provider="anthropic", api_key="", model="", base_url=""):
        self.provider_name = provider.lower()
        self.api_key = api_key or self._get_env_key()
        self.model = model or self.DEFAULT_MODELS.get(self.provider_name, "")
        self.base_url = base_url
        self._client = None

    def _get_env_key(self):
        env_map = {
            "anthropic": "ANTHROPIC_API_KEY",
            "openai": "OPENAI_API_KEY",
            "gemini": "GOOGLE_API_KEY",
            "mistral": "MISTRAL_API_KEY",
            "ollama": "",
            "openai_compatible": "OPENAI_API_KEY",
        }
        env_var = env_map.get(self.provider_name, "CODESENTRY_AI_KEY")
        return os.environ.get(env_var, os.environ.get("CODESENTRY_AI_KEY", ""))

    def _init_client(self):
        if self._client:
            return

        if self.provider_name == "anthropic":
            try:
                import anthropic
                self._client = anthropic.Anthropic(api_key=self.api_key)
            except ImportError:
                raise RuntimeError("Install anthropic: pip install anthropic")

        elif self.provider_name == "openai":
            try:
                import openai
                self._client = openai.OpenAI(api_key=self.api_key)
            except ImportError:
                raise RuntimeError("Install openai: pip install openai")

        elif self.provider_name == "openai_compatible":
            try:
                import openai
                self._client = openai.OpenAI(api_key=self.api_key, base_url=self.base_url)
            except ImportError:
                raise RuntimeError("Install openai: pip install openai")

        elif self.provider_name == "gemini":
            try:
                import google.generativeai as genai
                genai.configure(api_key=self.api_key)
                self._client = genai.GenerativeModel(self.model)
            except ImportError:
                raise RuntimeError("Install google-generativeai: pip install google-generativeai")

        elif self.provider_name == "mistral":
            try:
                from mistralai import Mistral
                self._client = Mistral(api_key=self.api_key)
            except ImportError:
                raise RuntimeError("Install mistralai: pip install mistralai")

        elif self.provider_name == "ollama":
            try:
                import ollama as ollama_lib
                self._client = ollama_lib
                if self.base_url:
                    from ollama import Client
                    self._client = Client(host=self.base_url)
            except ImportError:
                raise RuntimeError("Install ollama: pip install ollama")

    def _call_ai(self, prompt, system=SYSTEM_PROMPT):
        self._init_client()
        try:
            if self.provider_name == "anthropic":
                r = self._client.messages.create(
                    model=self.model, max_tokens=4096, system=system,
                    messages=[{"role": "user", "content": prompt}])
                return r.content[0].text

            elif self.provider_name in ("openai", "openai_compatible"):
                r = self._client.chat.completions.create(
                    model=self.model, max_tokens=4096, temperature=0.1,
                    messages=[{"role": "system", "content": system},
                              {"role": "user", "content": prompt}])
                return r.choices[0].message.content

            elif self.provider_name == "gemini":
                r = self._client.generate_content(f"{system}\n\n{prompt}")
                return r.text

            elif self.provider_name == "mistral":
                r = self._client.chat.complete(
                    model=self.model, max_tokens=4096, temperature=0.1,
                    messages=[{"role": "system", "content": system},
                              {"role": "user", "content": prompt}])
                return r.choices[0].message.content

            elif self.provider_name == "ollama":
                r = self._client.chat(
                    model=self.model,
                    messages=[{"role": "system", "content": system},
                              {"role": "user", "content": prompt}])
                return r["message"]["content"]

        except Exception as e:
            raise RuntimeError(f"AI analysis failed ({self.provider_name}): {e}")

    def _parse_response(self, response):
        # Extract JSON from markdown blocks or raw
        m = re.search(r'```(?:json)?\s*\n?(.*?)\n?```', response, re.DOTALL)
        if m:
            js = m.group(1)
        else:
            m = re.search(r'\[.*\]', response, re.DOTALL)
            js = m.group(0) if m else "[]"
        try:
            r = json.loads(js)
            return r if isinstance(r, list) else []
        except json.JSONDecodeError:
            return []

    # ── Pass 2a: Quick Triage (unflagged files) ──

    def is_high_risk_file(self, file_path):
        """Check if a file name/path suggests it's security-sensitive."""
        name = file_path.lower()
        return any(re.search(p, name) for p in HIGH_RISK_PATTERNS)

    def triage_file(self, file_path, code, language):
        """Quick AI triage on a file with no static findings.
        Returns list of new finding dicts the static scanner missed."""
        max_chars = 10000
        if len(code) > max_chars:
            code = code[:max_chars] + "\n\n# ... (truncated)"

        prompt = TRIAGE_PROMPT.format(
            file_path=file_path, language=language, code=code)
        response = self._call_ai(prompt)
        return self._parse_response(response)

    # ── Pass 2b: Deep Validation (flagged files) ──

    def deep_validate(self, file_path, code, language, findings):
        """Deep AI analysis on a file with static findings.
        Validates each finding as confirmed/false_positive/needs_review.
        Also discovers new vulnerabilities.
        Returns (validated_findings, new_findings, false_positives)."""
        findings_summary = "\n".join([
            f"- [{f.finding_id}] Line {f.line_number}: {f.rule.name} "
            f"({f.rule.severity}) — {f.matched_code[:100]}"
            for f in findings
        ])

        max_chars = 10000
        if len(code) > max_chars:
            code = code[:max_chars] + "\n\n# ... (truncated)"

        prompt = DEEP_PROMPT.format(
            file_path=file_path, language=language,
            findings_summary=findings_summary, code=code)

        response = self._call_ai(prompt)
        ai_results = self._parse_response(response)

        confirmed = []
        false_positives = []
        new_findings = []

        for item in ai_results:
            verdict = item.get("verdict", "").lower()
            if verdict == "false_positive":
                false_positives.append(item)
            elif verdict in ("confirmed", "needs_review"):
                confirmed.append(item)
            else:
                # No verdict = new finding discovered by AI
                new_findings.append(item)

        return confirmed, new_findings, false_positives
