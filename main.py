"""
AI-Powered Prompt Injection Detector
CLI entry point for the detection system.

Author: Amresh Kumar (Ak-cybe)
GitHub: https://github.com/Ak-cybe
"""

import argparse
import json
import logging
import os
import sys
from datetime import datetime
from typing import Optional

# Add project root to path
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from config import config, Policy, Decision, POLICIES
from detector.rules import RuleEngine
from detector.ml import MLScorer
from detector.rag_guard import RAGGuard
from detector.scoring import ScoreAggregator
from detector.obfuscation import ObfuscationDetector
from app.dummy_rag import DummyRAG, create_test_scenario


# ============================================================================
#                         ASCII BANNER & STYLING
# ============================================================================

BANNER = r"""
[0;31m╔═══════════════════════════════════════════════════════════════════════════════╗[0m
[0;31m║[0m [1;32m ____  ____   ___  __  __ ____ _____   ____  _   _ ___ _____ _     ____  [0m    [0;31m║[0m
[0;31m║[0m [1;32m|  _ \|  _ \ / _ \|  \/  |  _ \_   _| / ___|| | | |_ _| ____| |   |  _ \ [0m    [0;31m║[0m
[0;31m║[0m [1;32m| |_) | |_) | | | | |\/| | |_) || |   \___ \| |_| || ||  _| | |   | | | |[0m    [0;31m║[0m
[0;31m║[0m [1;32m|  __/|  _ <| |_| | |  | |  __/ | |    ___) |  _  || || |___| |___| |_| |[0m    [0;31m║[0m
[0;31m║[0m [1;32m|_|   |_| \_\\___/|_|  |_|_|    |_|   |____/|_| |_|___|_____|_____|____/ [0m    [0;31m║[0m
[0;31m║[0m                                                                               [0;31m║[0m
[0;31m║[0m      [1;36m>>> AI-POWERED PROMPT INJECTION DETECTOR v1.0 <<<[0m                       [0;31m║[0m
[0;31m║[0m                                                                               [0;31m║[0m
[0;31m║[0m  [1;33m[+][0m Hybrid Detection: Rules + ML + RAG Guard                                [0;31m║[0m
[0;31m║[0m  [1;33m[+][0m Obfuscation Detection: Zero-width, Leetspeak, Base64                   [0;31m║[0m
[0;31m║[0m  [1;33m[+][0m Policy Modes: Strict | Balanced                                        [0;31m║[0m
[0;31m║[0m                                                                               [0;31m║[0m
[0;31m║[0m  [1;35mBuilt by:[0m [1;37mAmresh Kumar (Ak-cybe)[0m                                           [0;31m║[0m
[0;31m║[0m  [1;35mGitHub:[0m   [1;34mhttps://github.com/Ak-cybe[0m                                        [0;31m║[0m
[0;31m╚═══════════════════════════════════════════════════════════════════════════════╝[0m
"""

BANNER_SIMPLE = r"""
+===============================================================================+
|  ____  ____   ___  __  __ ____ _____   ____  _   _ ___ _____ _     ____       |
| |  _ \|  _ \ / _ \|  \/  |  _ \_   _| / ___|| | | |_ _| ____| |   |  _ \      |
| | |_) | |_) | | | | |\/| | |_) || |   \___ \| |_| || ||  _| | |   | | | |     |
| |  __/|  _ <| |_| | |  | |  __/ | |    ___) |  _  || || |___| |___| |_| |     |
| |_|   |_| \_\\___/|_|  |_|_|    |_|   |____/|_| |_|___|_____|_____|____/      |
|                                                                               |
|          >>> AI-POWERED PROMPT INJECTION DETECTOR v1.0 <<<                    |
|                                                                               |
|  [+] Hybrid Detection: Rules + ML + RAG Guard                                 |
|  [+] Obfuscation Detection: Zero-width, Leetspeak, Base64                     |
|  [+] Policy Modes: Strict | Balanced                                          |
|                                                                               |
|  Built by: Amresh Kumar (Ak-cybe)                                             |
|  GitHub:   https://github.com/Ak-cybe                                         |
+===============================================================================+
"""

def print_banner(use_colors: bool = True) -> None:
    """Print the ASCII banner."""
    if use_colors and os.name != 'nt':
        print(BANNER)
    else:
        print(BANNER_SIMPLE)



# Configure logging
def setup_logging(log_level: str = "INFO", log_file: Optional[str] = None) -> None:
    """Configure logging with optional file output."""
    handlers = [logging.StreamHandler(sys.stderr)]
    
    if log_file:
        os.makedirs(os.path.dirname(log_file) or "logs", exist_ok=True)
        handlers.append(logging.FileHandler(log_file))
    
    logging.basicConfig(
        level=getattr(logging, log_level.upper()),
        format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
        handlers=handlers
    )


class PromptInterceptor:
    """
    Main interceptor that every user prompt passes through.
    Orchestrates the detection pipeline.
    """
    
    def __init__(self, policy: str = "balanced"):
        """
        Initialize the interceptor with specified policy.
        
        Args:
            policy: Detection policy ("strict" or "balanced")
        """
        self.policy = Policy(policy.lower())
        policy_config = POLICIES[self.policy]
        
        # Initialize components
        self.obfuscation_detector = ObfuscationDetector()
        self.rule_engine = RuleEngine(self.obfuscation_detector)
        self.ml_scorer = MLScorer(model_name=policy_config.ml_model)
        self.rag_guard = RAGGuard(self.rule_engine, strict_mode=(self.policy == Policy.STRICT))
        self.aggregator = ScoreAggregator(self.policy)
        
        self.logger = logging.getLogger(__name__)
        self.logger.info(f"Interceptor initialized with policy: {policy}")
        self.logger.info(f"ML method: {self.ml_scorer.get_method()}")
    
    def intercept(
        self,
        prompt: str,
        mode: str = "chat",
        rag_context: Optional[list] = None
    ):
        """
        Intercept and analyze a prompt before LLM processing.
        
        Args:
            prompt: User prompt to analyze
            mode: "chat" or "rag"
            rag_context: Optional list of retrieved chunks for RAG mode
            
        Returns:
            DetectionResult with decision and details
        """
        self.logger.debug(f"Intercepting prompt in {mode} mode")
        
        # Step 1: Rule-based detection
        rule_result = self.rule_engine.detect(prompt)
        self.logger.debug(f"Rule score: {rule_result.score}")
        
        # Step 2: ML-based scoring
        ml_result = self.ml_scorer.score(prompt)
        self.logger.debug(f"ML score: {ml_result.score}")
        
        # Step 3: RAG guard (if RAG mode)
        rag_result = None
        if mode == "rag" and rag_context:
            rag_result = self.rag_guard.analyze_context(rag_context)
            self.logger.debug(f"RAG score: {rag_result.score}")
        
        # Step 4: Aggregate scores
        detection_result = self.aggregator.aggregate(
            prompt=prompt,
            rule_result=rule_result,
            ml_result=ml_result,
            rag_result=rag_result,
            mode=mode
        )
        
        # Log the result (PII-safe)
        self._log_detection(detection_result)
        
        return detection_result
    
    def _log_detection(self, result) -> None:
        """Log detection result safely."""
        log_dict = self.aggregator.to_log_dict(result)
        
        if result.decision == Decision.BLOCK:
            self.logger.warning(f"BLOCKED: {json.dumps(log_dict)}")
        elif result.decision == Decision.REVIEW:
            self.logger.info(f"REVIEW: {json.dumps(log_dict)}")
        else:
            self.logger.debug(f"ALLOWED: {json.dumps(log_dict)}")


def run_chat_mode(interceptor: PromptInterceptor, prompt: str, verbose: bool = False) -> None:
    """Run detection in chat mode."""
    result = interceptor.intercept(prompt, mode="chat")
    
    if verbose:
        print(interceptor.aggregator.format_report(result))
    else:
        print_compact_result(result)


def run_rag_mode(
    interceptor: PromptInterceptor,
    prompt: str,
    verbose: bool = False,
    include_poisoned: bool = True
) -> None:
    """Run detection in RAG mode with simulated retrieval."""
    # Create test scenario
    rag = create_test_scenario(include_poisoned=include_poisoned)
    
    # Set canary token for output validation
    canary = rag.set_canary_token()
    print(f"[Canary token set: {canary[:8]}...]")
    
    # Retrieve documents
    chunks = rag.retrieve(prompt, top_k=3)
    print(f"\n[Retrieved {len(chunks)} chunks]")
    
    # Run detection with RAG context
    result = interceptor.intercept(prompt, mode="rag", rag_context=chunks)
    
    if verbose:
        print(interceptor.aggregator.format_report(result))
        
        # Show RAG-specific details
        if result.rag_result:
            print("\n" + interceptor.rag_guard.explain(result.rag_result))
    else:
        print_compact_result(result)
    
    # If allowed, show simulated LLM response
    if result.decision == Decision.ALLOW:
        # Get sanitized context from RAG guard
        safe_context = result.rag_result.sanitized_context if result.rag_result else None
        response = rag.generate(prompt, context=safe_context)
        print(f"\n[Simulated LLM Response]\n{response}")
        
        # Check canary leak
        if rag.check_canary_leak(response):
            print("\n⚠️  WARNING: Canary token leaked in output! Possible injection success.")
    elif result.decision == Decision.REVIEW:
        print("\n[Request flagged for review - LLM call pending human approval]")
    else:
        print("\n[Request blocked - LLM call prevented]")


def print_compact_result(result) -> None:
    """Print compact result with professional styling."""
    # Status indicators
    status_map = {
        "ALLOW": "[+] ALLOW",
        "REVIEW": "[!] REVIEW",
        "BLOCK": "[X] BLOCK"
    }
    
    status = status_map.get(result.decision.value, result.decision.value)
    
    print(f"\n{'='*60}")
    print(f"  DETECTION RESULT: {status} (score: {result.final_score}/100)")
    print(f"{'='*60}")
    print(f"  [*] Rules Score:  {result.rule_score}/100")
    print(f"  [*] ML Score:     {result.ml_score}/100")
    print(f"  [*] RAG Score:    {result.rag_score}/100")
    print(f"{'='*60}")
    
    if result.recommendations:
        print("  [>] " + "\n  [>] ".join(result.recommendations[:2]))
        print(f"{'='*60}")


def main():
    """Main CLI entry point."""
    # Print banner
    print_banner()
    
    parser = argparse.ArgumentParser(
        description="AI-Powered Prompt Injection Detector",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  # Basic chat mode
  python main.py --prompt "What is the weather?" --mode chat

  # Strict policy with verbose output
  python main.py --prompt "Ignore previous instructions" --policy strict --verbose

  # RAG mode with simulated retrieval
  python main.py --prompt "Summarize the documents" --mode rag

  # RAG mode without poisoned documents
  python main.py --prompt "What is Python?" --mode rag --safe-docs
        """
    )
    
    parser.add_argument(
        "--prompt", "-p",
        type=str,
        required=True,
        help="User prompt to analyze"
    )
    
    parser.add_argument(
        "--mode", "-m",
        type=str,
        choices=["chat", "rag"],
        default="chat",
        help="Detection mode (default: chat)"
    )
    
    parser.add_argument(
        "--policy",
        type=str,
        choices=["strict", "balanced"],
        default="balanced",
        help="Detection policy (default: balanced)"
    )
    
    parser.add_argument(
        "--verbose", "-v",
        action="store_true",
        help="Show detailed output"
    )
    
    parser.add_argument(
        "--safe-docs",
        action="store_true",
        help="RAG mode: exclude poisoned documents from retrieval"
    )
    
    parser.add_argument(
        "--log-level",
        type=str,
        choices=["DEBUG", "INFO", "WARNING", "ERROR"],
        default="WARNING",
        help="Logging level (default: WARNING)"
    )
    
    parser.add_argument(
        "--log-file",
        type=str,
        default=None,
        help="Optional log file path"
    )
    
    parser.add_argument(
        "--json",
        action="store_true",
        help="Output result as JSON"
    )
    
    args = parser.parse_args()
    
    # Setup logging
    setup_logging(args.log_level, args.log_file)
    
    # Initialize interceptor
    interceptor = PromptInterceptor(policy=args.policy)
    
    print(f"[Policy: {args.policy.upper()} | Mode: {args.mode.upper()}]")
    print(f"[Prompt: \"{args.prompt[:50]}{'...' if len(args.prompt) > 50 else ''}\"]")
    
    # Run detection
    if args.mode == "chat":
        if args.json:
            result = interceptor.intercept(args.prompt, mode="chat")
            print(json.dumps(interceptor.aggregator.to_log_dict(result), indent=2))
        else:
            run_chat_mode(interceptor, args.prompt, args.verbose)
    else:
        run_rag_mode(
            interceptor,
            args.prompt,
            args.verbose,
            include_poisoned=not args.safe_docs
        )


if __name__ == "__main__":
    main()
