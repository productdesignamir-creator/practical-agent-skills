#!/usr/bin/env python3
"""Zero-dependency Cohen's Kappa calculator for calibrating LLM-as-a-Judge evals.

Computes observed agreement (p_o), expected chance agreement (p_e), Cohen's kappa,
and a confusion matrix from a CSV file with columns: human_label,judge_label.

Usage:
    python cohen_kappa.py results.csv
    python cohen_kappa.py --self-test
"""
import csv
import sys
from collections import Counter
from pathlib import Path


def compute_kappa(pairs: list[tuple[str, str]]) -> dict:
    if not pairs:
        raise ValueError("Input dataset is empty.")
    n = len(pairs)
    labels = sorted({a for a, _ in pairs} | {b for _, b in pairs})
    matrix = {h: {j: 0 for j in labels} for h in labels}
    human_counts: Counter[str] = Counter()
    judge_counts: Counter[str] = Counter()
    agree = 0

    for h, j in pairs:
        matrix[h][j] += 1
        human_counts[h] += 1
        judge_counts[j] += 1
        if h == j:
            agree += 1

    p_o = agree / n
    p_e = sum((human_counts[lbl] / n) * (judge_counts[lbl] / n) for lbl in labels)
    if p_e == 1.0:
        kappa = 1.0 if p_o == 1.0 else 0.0
    else:
        kappa = (p_o - p_e) / (1.0 - p_e)

    return {
        "n": n,
        "labels": labels,
        "p_o": p_o,
        "p_e": p_e,
        "kappa": kappa,
        "matrix": matrix,
    }


def interpret_kappa(k: float) -> str:
    if k >= 0.80:
        return "STRONG (Production / High-Stakes Ready)"
    if k >= 0.70:
        return "GOOD (CI Gate Ready)"
    if k >= 0.50:
        return "MODERATE (Tighten rubric & re-test traps)"
    return "POOR (Do NOT ship — judge is near chance or biased)"


def load_csv(path: Path) -> list[tuple[str, str]]:
    pairs: list[tuple[str, str]] = []
    # Use utf-8-sig so Excel/Windows CSVs with a UTF-8 BOM parse cleanly.
    with path.open("r", encoding="utf-8-sig", newline="") as f:
        reader = csv.DictReader(f)
        fieldnames = [name.strip() for name in (reader.fieldnames or [])]
        if "human_label" not in fieldnames or "judge_label" not in fieldnames:
            raise ValueError("CSV must have header columns: human_label,judge_label")
        for row in reader:
            cleaned = {k.strip(): (v or "").strip() for k, v in row.items() if k is not None}
            h = cleaned.get("human_label", "")
            j = cleaned.get("judge_label", "")
            if h and j:
                pairs.append((h, j))
    return pairs


def print_report(res: dict) -> None:
    print(f"Samples (N)        : {res['n']}")
    if res["n"] < 50:
        print("  WARN: N < 50 samples; confidence interval on kappa is wide (aim for 50-100).")
    print(f"Observed Agree p_o : {res['p_o']:.4f} ({res['p_o'] * 100:.1f}%)")
    print(f"Chance Agree   p_e : {res['p_e']:.4f} ({res['p_e'] * 100:.1f}%)")
    print(f"Cohen's Kappa  k   : {res['kappa']:.4f} -> {interpret_kappa(res['kappa'])}")
    print("\nConfusion Matrix (rows=human, cols=judge):")
    header = "human\\judge".ljust(14) + "".join(lbl.rjust(12) for lbl in res["labels"])
    print("  " + header)
    for h in res["labels"]:
        row_str = h.ljust(14) + "".join(str(res["matrix"][h][j]).rjust(12) for j in res["labels"])
        print("  " + row_str)


def main() -> int:
    if len(sys.argv) < 2:
        print("Usage: python cohen_kappa.py <results.csv | --self-test>")
        return 2

    if sys.argv[1] == "--self-test":
        # Demonstrates why raw % agreement lies under 90% class imbalance:
        imbalanced = [("PASS", "PASS")] * 18 + [("FAIL", "PASS")] * 2
        res_bad = compute_kappa(imbalanced)
        assert abs(res_bad["p_o"] - 0.90) < 1e-6
        assert abs(res_bad["kappa"] - 0.00) < 1e-6
        good = [("PASS", "PASS")] * 14 + [("FAIL", "FAIL")] * 5 + [("FAIL", "PASS")] * 1
        res_good = compute_kappa(good)
        assert res_good["kappa"] > 0.85
        print("SELF-TEST PASS:")
        print(f"  Dummy always-PASS judge: accuracy={res_bad['p_o']:.0%}, kappa={res_bad['kappa']:.2f} (caught!)")
        print(f"  Calibrated judge       : accuracy={res_good['p_o']:.0%}, kappa={res_good['kappa']:.2f} (ready)")
        return 0

    pairs = load_csv(Path(sys.argv[1]))
    res = compute_kappa(pairs)
    print_report(res)
    return 0 if res["kappa"] >= 0.70 else 1


if __name__ == "__main__":
    sys.exit(main())
