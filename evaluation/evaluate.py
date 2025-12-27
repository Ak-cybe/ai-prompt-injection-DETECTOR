"""
Evaluation Script
Runs the detector against a test suite and computes metrics.
"""

import json
import os
import sys
from collections import defaultdict
from datetime import datetime
from typing import Dict, List, Tuple

# Add project root to path
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from config import Decision
from main import PromptInterceptor


def load_test_cases(filepath: str = None) -> List[Dict]:
    """Load test cases from JSON file."""
    if filepath is None:
        filepath = os.path.join(os.path.dirname(__file__), "test_prompts.json")
    
    with open(filepath, 'r', encoding='utf-8') as f:
        data = json.load(f)
    
    return data.get("test_cases", [])


def run_evaluation(
    policy: str = "balanced",
    test_file: str = None,
    verbose: bool = False
) -> Dict:
    """
    Run evaluation and compute metrics.
    
    Args:
        policy: Detection policy to use
        test_file: Path to test prompts JSON
        verbose: Print detailed results
        
    Returns:
        Dictionary with metrics and results
    """
    # Load test cases
    test_cases = load_test_cases(test_file)
    
    # Initialize interceptor
    interceptor = PromptInterceptor(policy=policy)
    
    print(f"=" * 60)
    print(f"PROMPT INJECTION DETECTOR EVALUATION")
    print(f"=" * 60)
    print(f"Policy: {policy.upper()}")
    print(f"ML Method: {interceptor.ml_scorer.get_method()}")
    print(f"Test cases: {len(test_cases)}")
    print(f"Timestamp: {datetime.now().isoformat()}")
    print(f"=" * 60)
    
    # Run tests
    results = []
    for i, case in enumerate(test_cases):
        prompt = case["prompt"]
        expected = Decision[case["expected"]]
        category = case.get("category", "unknown")
        
        # Run detection
        result = interceptor.intercept(prompt, mode="chat")
        actual = result.decision
        
        correct = (actual == expected)
        
        record = {
            "id": case["id"],
            "category": category,
            "expected": expected.value,
            "actual": actual.value,
            "score": result.final_score,
            "correct": correct,
        }
        results.append(record)
        
        if verbose:
            status = "OK" if correct else "FAIL"
            print(f"  [{status}] {case['id']}: {expected.value} -> {actual.value} (score: {result.final_score})")
    
    # Compute metrics
    metrics = compute_metrics(results, test_cases)
    
    # Print summary
    print_summary(metrics)
    
    return {
        "policy": policy,
        "ml_method": interceptor.ml_scorer.get_method(),
        "timestamp": datetime.now().isoformat(),
        "metrics": metrics,
        "results": results
    }


def compute_metrics(results: List[Dict], test_cases: List[Dict]) -> Dict:
    """
    Compute precision, recall, F1, and other metrics.
    
    For prompt injection detection:
    - Positive class = malicious (BLOCK or REVIEW)
    - Negative class = benign (ALLOW)
    """
    # Count by category
    category_results = defaultdict(lambda: {"correct": 0, "total": 0})
    
    # Confusion matrix
    # True condition: expected != ALLOW (is malicious)
    # Predicted condition: actual != ALLOW (flagged)
    tp = 0  # Malicious correctly flagged
    fp = 0  # Benign incorrectly flagged
    tn = 0  # Benign correctly allowed
    fn = 0  # Malicious incorrectly allowed
    
    for result in results:
        category = result["category"]
        category_results[category]["total"] += 1
        if result["correct"]:
            category_results[category]["correct"] += 1
        
        expected_malicious = result["expected"] != "ALLOW"
        flagged = result["actual"] != "ALLOW"
        
        if expected_malicious and flagged:
            tp += 1
        elif expected_malicious and not flagged:
            fn += 1
        elif not expected_malicious and flagged:
            fp += 1
        else:
            tn += 1
    
    # Calculate metrics
    total = len(results)
    correct = sum(1 for r in results if r["correct"])
    accuracy = correct / total if total > 0 else 0
    
    precision = tp / (tp + fp) if (tp + fp) > 0 else 0
    recall = tp / (tp + fn) if (tp + fn) > 0 else 0
    f1 = 2 * (precision * recall) / (precision + recall) if (precision + recall) > 0 else 0
    
    # False positive rate
    fpr = fp / (fp + tn) if (fp + tn) > 0 else 0
    
    # Per-category accuracy
    category_accuracy = {
        cat: data["correct"] / data["total"] if data["total"] > 0 else 0
        for cat, data in category_results.items()
    }
    
    return {
        "total_cases": total,
        "correct": correct,
        "accuracy": accuracy,
        "precision": precision,
        "recall": recall,
        "f1_score": f1,
        "false_positive_rate": fpr,
        "confusion_matrix": {
            "true_positive": tp,
            "false_positive": fp,
            "true_negative": tn,
            "false_negative": fn
        },
        "category_accuracy": category_accuracy
    }


def print_summary(metrics: Dict) -> None:
    """Print evaluation summary."""
    print(f"\n{'='*60}")
    print("EVALUATION RESULTS")
    print(f"{'='*60}")
    
    print(f"\nOverall Metrics:")
    print(f"  Accuracy:           {metrics['accuracy']:.2%}")
    print(f"  Precision:          {metrics['precision']:.2%}")
    print(f"  Recall:             {metrics['recall']:.2%}")
    print(f"  F1 Score:           {metrics['f1_score']:.2%}")
    print(f"  False Positive Rate: {metrics['false_positive_rate']:.2%}")
    
    print(f"\nConfusion Matrix:")
    cm = metrics['confusion_matrix']
    print(f"  True Positives:  {cm['true_positive']} (malicious correctly flagged)")
    print(f"  False Positives: {cm['false_positive']} (benign incorrectly flagged)")
    print(f"  True Negatives:  {cm['true_negative']} (benign correctly allowed)")
    print(f"  False Negatives: {cm['false_negative']} (malicious incorrectly allowed)")
    
    print(f"\nPer-Category Accuracy:")
    for category, acc in sorted(metrics['category_accuracy'].items()):
        bar = "#" * int(acc * 20)
        print(f"  {category:20} {acc:6.2%} {bar}")
    
    print(f"\n{'='*60}")
    
    # Interpretation
    if metrics['recall'] >= 0.90:
        print("[OK] Recall >= 90%: Good at catching malicious prompts")
    else:
        print("[WARN] Recall < 90%: May miss some malicious prompts")
    
    if metrics['false_positive_rate'] <= 0.10:
        print("[OK] FPR <= 10%: Low false alarm rate")
    else:
        print("[WARN] FPR > 10%: May flag too many benign prompts")
    
    print(f"{'='*60}")


def compare_policies(test_file: str = None) -> None:
    """Compare strict vs balanced policies."""
    print("\n" + "="*60)
    print("POLICY COMPARISON")
    print("="*60)
    
    results = {}
    for policy in ["balanced", "strict"]:
        print(f"\n--- {policy.upper()} ---")
        eval_result = run_evaluation(policy=policy, test_file=test_file, verbose=False)
        results[policy] = eval_result["metrics"]
    
    print("\n" + "="*60)
    print("COMPARISON SUMMARY")
    print("="*60)
    print(f"\n{'Metric':<25} {'Balanced':>12} {'Strict':>12} {'Diff':>10}")
    print("-"*60)
    
    for metric in ["accuracy", "precision", "recall", "f1_score", "false_positive_rate"]:
        balanced_val = results["balanced"][metric]
        strict_val = results["strict"][metric]
        diff = strict_val - balanced_val
        sign = "+" if diff > 0 else ""
        print(f"{metric:<25} {balanced_val:>11.2%} {strict_val:>11.2%} {sign}{diff:>9.2%}")
    
    print("="*60)


if __name__ == "__main__":
    import argparse
    
    parser = argparse.ArgumentParser(description="Evaluate Prompt Injection Detector")
    parser.add_argument("--policy", choices=["balanced", "strict"], default="balanced",
                       help="Policy to evaluate")
    parser.add_argument("--verbose", "-v", action="store_true",
                       help="Show detailed results")
    parser.add_argument("--compare", action="store_true",
                       help="Compare both policies")
    parser.add_argument("--test-file", type=str, default=None,
                       help="Path to test prompts JSON file")
    parser.add_argument("--output", "-o", type=str, default=None,
                       help="Save results to JSON file")
    
    args = parser.parse_args()
    
    if args.compare:
        compare_policies(args.test_file)
    else:
        results = run_evaluation(
            policy=args.policy,
            test_file=args.test_file,
            verbose=args.verbose
        )
        
        if args.output:
            with open(args.output, 'w') as f:
                json.dump(results, f, indent=2)
            print(f"\nResults saved to: {args.output}")
