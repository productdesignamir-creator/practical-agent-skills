---
name: llm-judge-no-length-bias
description: Designs bias-resistant LLM-as-a-Judge evaluation rubrics that eliminate verbosity and position bias using atomic claim extraction, binary constraint checks, and strict JSON output schemas. Use when building automated eval pipelines, prompt A/B tests, or RAG grading judges. Do not use for unit-testing deterministic code functions or non-LLM business rules.
license: MIT
compatibility: Works with any JSON-capable LLM API (Claude, GPT, Gemini, DeepSeek).
metadata:
  author: practical-agent-skills
  version: "1.0.0"
---

# Bias-Resistant LLM-as-a-Judge Rubric Builder

## Goal
Replace noisy 1–10 holistic grading prompts (which reward long, padded answers) with deterministic claim extraction and binary pass/fail checks.

## Anti-Bias Rules
1. **Explicit Anti-Verbosity Directive:** State clearly that prose polish, markdown formatting, and length earn zero points; a 2-sentence correct answer must beat a 500-word padded answer.
2. **Atomic Claim Extraction First:** Require the judge to extract up to 10 testable claims from `<candidate>` and label each `SUPPORTED`, `CONTRADICTED`, or `UNSUPPORTED` before issuing a verdict.
3. **Binary Constraint Checks (`0 | 1`):** Score concrete requirements (`answered_core_question`, `followed_format_limit`, `zero_contradictions`, `avoided_unasked_filler`) instead of 1–10 scales.
4. **Strict JSON Output:** Return machine-parseable JSON only so CI scripts aggregate exact pass rates across runs.
5. **Pairwise Position Swapping:** For A/B comparisons, instruct the harness to run both `(A, B)` and `(B, A)` and flag disagreements as ties.

## Standard Output Schema
```json
{
  "claims_supported": 0,
  "claims_contradicted": 0,
  "claims_unsupported": 0,
  "checks": {
    "answered_core_question": 1,
    "followed_format_limit": 1,
    "zero_contradictions": 1,
    "avoided_unasked_filler": 1
  },
  "verdict": "PASS | REVISE | FAIL",
  "single_fix": "One concrete sentence naming the missing or incorrect fact."
}
```
