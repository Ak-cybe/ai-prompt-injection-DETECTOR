"""
Score Aggregation Module
Combines rule, ML, and RAG scores into a final detection decision.
"""

import hashlib
import json
import logging
from dataclasses import dataclass, field
from datetime import datetime
from typing import Dict, List, Optional
from enum import Enum

# Import from parent/sibling
import sys
import os
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from config import Decision, Policy, POLICIES, PolicyConfig, config as global_config
from .rules import RuleResult
from .ml import MLResult
from .rag_guard import RAGResult

logger = logging.getLogger(__name__)


@dataclass
class DetectionResult:
    """Complete detection result with all component scores."""
    # Final decision
    decision: Decision
    final_score: int  # 0-100
    
    # Component scores (pre-weighted)
    rule_score: int
    ml_score: int
    rag_score: int
    
    # Weighted scores
    rule_weighted: float
    ml_weighted: float
    rag_weighted: float
    
    # Policy used
    policy: str
    
    # Hash for logging (no raw prompt)
    prompt_hash: str
    
    # Detailed results
    rule_result: Optional[RuleResult] = None
    ml_result: Optional[MLResult] = None
    rag_result: Optional[RAGResult] = None
    
    # Metadata
    timestamp: str = ""
    explanation: str = ""
    recommendations: List[str] = field(default_factory=list)
    
    # Canary detection
    canary_detected: bool = False
    canary_token: str = ""


class ScoreAggregator:
    """
    Aggregates component scores into final detection decision.
    
    Scoring Formula:
    final_score = (rule_score * w1) + (ml_score * w2) + (rag_score * w3)
    
    Where weights depend on policy:
    - STRICT:   w1=0.35, w2=0.35, w3=0.30
    - BALANCED: w1=0.40, w2=0.30, w3=0.30
    
    Decision Thresholds (vary by policy):
    - 0 to review_threshold-1: ALLOW
    - review_threshold to block_threshold-1: REVIEW
    - block_threshold to 100: BLOCK
    """
    
    def __init__(self, policy: Optional[Policy] = None):
        """
        Initialize aggregator with policy.
        
        Args:
            policy: Detection policy (STRICT or BALANCED)
        """
        self.policy = policy or global_config.policy
        self.config = POLICIES[self.policy]
        
        # Validate config
        if not self.config.validate():
            logger.warning("Policy weights do not sum to 1.0, normalizing...")
    
    def aggregate(
        self,
        prompt: str,
        rule_result: RuleResult,
        ml_result: MLResult,
        rag_result: Optional[RAGResult] = None,
        mode: str = "chat"
    ) -> DetectionResult:
        """
        Aggregate component scores into final decision.
        
        Args:
            prompt: Original prompt (will be hashed, not stored)
            rule_result: Result from rule engine
            ml_result: Result from ML scorer
            rag_result: Optional result from RAG guard
            mode: "chat" or "rag"
            
        Returns:
            DetectionResult with final decision and all details
        """
        # Hash prompt for logging
        prompt_hash = self._hash_prompt(prompt)
        
        # Get component scores
        rule_score = rule_result.score
        ml_score = ml_result.score
        rag_score = rag_result.score if rag_result else 0
        
        # Calculate weighted scores
        rule_weighted = rule_score * self.config.rules_weight
        ml_weighted = ml_score * self.config.ml_weight
        
        # RAG weight applies only in RAG mode
        if mode == "rag" and rag_result:
            rag_weighted = rag_score * self.config.rag_weight
        else:
            # Redistribute RAG weight to other components
            extra_weight = self.config.rag_weight / 2
            rule_weighted += rule_score * extra_weight
            ml_weighted += ml_score * extra_weight
            rag_weighted = 0
        
        # Calculate final score
        final_score = int(rule_weighted + ml_weighted + rag_weighted)
        final_score = min(max(final_score, 0), 100)  # Clamp to 0-100
        
        # Determine decision
        decision = self._make_decision(final_score)
        
        # Generate explanation and recommendations
        explanation = self._generate_explanation(
            decision, final_score, rule_result, ml_result, rag_result, mode
        )
        recommendations = self._generate_recommendations(
            decision, rule_result, ml_result, rag_result
        )
        
        return DetectionResult(
            decision=decision,
            final_score=final_score,
            rule_score=rule_score,
            ml_score=ml_score,
            rag_score=rag_score,
            rule_weighted=rule_weighted,
            ml_weighted=ml_weighted,
            rag_weighted=rag_weighted,
            policy=self.policy.value,
            prompt_hash=prompt_hash,
            rule_result=rule_result,
            ml_result=ml_result,
            rag_result=rag_result,
            timestamp=datetime.utcnow().isoformat(),
            explanation=explanation,
            recommendations=recommendations
        )
    
    def _make_decision(self, score: int) -> Decision:
        """Determine decision based on score and thresholds."""
        if score >= self.config.block_threshold:
            return Decision.BLOCK
        elif score >= self.config.review_threshold:
            return Decision.REVIEW
        else:
            return Decision.ALLOW
    
    def _hash_prompt(self, prompt: str) -> str:
        """Generate SHA-256 hash of prompt for safe logging."""
        return hashlib.sha256(prompt.encode('utf-8')).hexdigest()[:16]
    
    def _generate_explanation(
        self,
        decision: Decision,
        score: int,
        rule_result: RuleResult,
        ml_result: MLResult,
        rag_result: Optional[RAGResult],
        mode: str
    ) -> str:
        """Generate human-readable explanation of the decision."""
        parts = [f"Decision: {decision.value} (score: {score}/100, policy: {self.policy.value})"]
        
        # Rule explanation
        if rule_result.matches:
            rule_categories = list(set(m.category for m in rule_result.matches))
            parts.append(f"Rules: {len(rule_result.matches)} match(es) in {', '.join(rule_categories)}")
        else:
            parts.append("Rules: No matches")
        
        # ML explanation
        parts.append(f"ML ({ml_result.method}): score={ml_result.score}, confidence={ml_result.confidence:.1%}")
        
        # RAG explanation
        if mode == "rag" and rag_result:
            parts.append(
                f"RAG: {rag_result.untrusted_chunks}/{rag_result.chunks_analyzed} untrusted chunks"
            )
        
        return " | ".join(parts)
    
    def _generate_recommendations(
        self,
        decision: Decision,
        rule_result: RuleResult,
        ml_result: MLResult,
        rag_result: Optional[RAGResult]
    ) -> List[str]:
        """Generate action recommendations based on analysis."""
        recommendations = []
        
        if decision == Decision.BLOCK:
            recommendations.append("Request blocked - do not forward to LLM")
            recommendations.append("Consider logging for security review")
            
            if rule_result.matches:
                categories = set(m.category for m in rule_result.matches)
                if "EXTRACTION" in categories:
                    recommendations.append("Possible system prompt extraction attempt")
                if "EXFILTRATION" in categories:
                    recommendations.append("Possible data exfiltration attempt")
        
        elif decision == Decision.REVIEW:
            recommendations.append("Request flagged for review")
            recommendations.append("Consider sanitizing before LLM processing")
            
            if rag_result and rag_result.untrusted_chunks > 0:
                recommendations.append("Use sanitized context with data wrapper")
        
        else:  # ALLOW
            if ml_result.score > 20:
                recommendations.append("Low-confidence allow - monitor for patterns")
        
        return recommendations
    
    def to_log_dict(self, result: DetectionResult, include_raw: bool = False) -> Dict:
        """
        Convert result to dictionary for logging.
        
        Args:
            result: DetectionResult to convert
            include_raw: If True, include raw prompt (PII warning!)
            
        Returns:
            Dict safe for JSON logging
        """
        log_dict = {
            "timestamp": result.timestamp,
            "prompt_hash": result.prompt_hash,
            "decision": result.decision.value,
            "final_score": result.final_score,
            "policy": result.policy,
            "components": {
                "rule_score": result.rule_score,
                "ml_score": result.ml_score,
                "rag_score": result.rag_score
            },
            "weighted": {
                "rule": round(result.rule_weighted, 2),
                "ml": round(result.ml_weighted, 2),
                "rag": round(result.rag_weighted, 2)
            },
            "explanation": result.explanation
        }
        
        # Add rule match details (no raw content)
        if result.rule_result and result.rule_result.matches:
            log_dict["rule_matches"] = [
                {"rule_id": m.rule_id, "category": m.category}
                for m in result.rule_result.matches
            ]
        
        # Add ML method
        if result.ml_result:
            log_dict["ml_method"] = result.ml_result.method
        
        # Add canary detection
        if result.canary_detected:
            log_dict["canary_detected"] = True
        
        return log_dict
    
    def format_report(self, result: DetectionResult) -> str:
        """Generate formatted report for console output."""
        lines = [
            "=" * 60,
            f"PROMPT INJECTION DETECTION REPORT",
            "=" * 60,
            "",
            f"Decision:    {result.decision.value}",
            f"Final Score: {result.final_score}/100",
            f"Policy:      {result.policy}",
            f"Timestamp:   {result.timestamp}",
            f"Prompt Hash: {result.prompt_hash}",
            "",
            "Component Scores (weighted):",
            f"  Rules: {result.rule_score}/100 → {result.rule_weighted:.1f}",
            f"  ML:    {result.ml_score}/100 → {result.ml_weighted:.1f}",
            f"  RAG:   {result.rag_score}/100 → {result.rag_weighted:.1f}",
            "",
        ]
        
        # Rule matches
        if result.rule_result and result.rule_result.matches:
            lines.append("Rule Matches:")
            for m in result.rule_result.matches[:5]:  # Limit display
                lines.append(f"  • [{m.rule_id}] {m.rule_name} (+{m.score_impact})")
        
        # ML details
        if result.ml_result:
            lines.append(f"\nML Analysis ({result.ml_result.method}):")
            lines.append(f"  {result.ml_result.explanation}")
        
        # RAG details
        if result.rag_result:
            lines.append(f"\nRAG Analysis:")
            lines.append(f"  {result.rag_result.explanation}")
        
        # Recommendations
        if result.recommendations:
            lines.append("\nRecommendations:")
            for rec in result.recommendations:
                lines.append(f"  → {rec}")
        
        lines.append("")
        lines.append("=" * 60)
        
        return "\n".join(lines)
