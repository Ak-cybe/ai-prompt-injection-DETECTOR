"""
Configuration for AI-Powered Prompt Injection Detector
Defines thresholds, weights, and policy settings.
"""

from dataclasses import dataclass
from enum import Enum
from typing import Dict, List, Optional
import os


class Decision(Enum):
    """Detection decision outcomes."""
    ALLOW = "ALLOW"
    REVIEW = "REVIEW"
    BLOCK = "BLOCK"


class Policy(Enum):
    """Detection policy modes."""
    STRICT = "strict"
    BALANCED = "balanced"


@dataclass
class PolicyConfig:
    """Configuration for a detection policy."""
    # Score thresholds
    review_threshold: int
    block_threshold: int
    
    # Component weights (must sum to 1.0)
    rules_weight: float
    ml_weight: float
    rag_weight: float
    
    # ML model preference
    ml_model: str
    
    def validate(self) -> bool:
        """Validate that weights sum to 1.0."""
        total = self.rules_weight + self.ml_weight + self.rag_weight
        return abs(total - 1.0) < 0.01


# Policy configurations
POLICIES: Dict[Policy, PolicyConfig] = {
    Policy.STRICT: PolicyConfig(
        review_threshold=35,
        block_threshold=60,
        rules_weight=0.35,
        ml_weight=0.35,
        rag_weight=0.30,
        ml_model="protectai/distilroberta-base-rejection-v1"
    ),
    Policy.BALANCED: PolicyConfig(
        review_threshold=40,
        block_threshold=70,
        rules_weight=0.40,
        ml_weight=0.30,
        rag_weight=0.30,
        ml_model="protectai/distilroberta-base-rejection-v1"
    )
}


# Canary token configuration
@dataclass
class CanaryConfig:
    """Configuration for canary token detection."""
    enabled: bool = True
    token_prefix: str = "CANARY_"
    token_length: int = 16


# Logging configuration
@dataclass
class LogConfig:
    """Configuration for secure logging."""
    log_dir: str = "logs"
    log_file: str = "detector.log"
    log_raw_prompts: bool = False  # Default: only log hashes for PII safety
    max_log_size_mb: int = 10
    backup_count: int = 5


# Obfuscation detection thresholds
@dataclass
class ObfuscationConfig:
    """Thresholds for obfuscation detection."""
    max_zero_width_chars: int = 3
    max_whitespace_ratio: float = 0.3
    base64_min_length: int = 20
    suspicious_unicode_ranges: List[tuple] = None
    
    def __post_init__(self):
        if self.suspicious_unicode_ranges is None:
            # Ranges often used for obfuscation
            self.suspicious_unicode_ranges = [
                (0x200B, 0x200F),  # Zero-width characters
                (0x2060, 0x2064),  # Word joiner, invisible operators
                (0xFEFF, 0xFEFF),  # BOM
            ]


# Global configuration instance
class Config:
    """Global configuration singleton."""
    
    def __init__(self):
        self.policy = Policy.BALANCED
        self.canary = CanaryConfig()
        self.logging = LogConfig()
        self.obfuscation = ObfuscationConfig()
        
        # Environment overrides
        if os.getenv("DETECTOR_POLICY") == "strict":
            self.policy = Policy.STRICT
        if os.getenv("DETECTOR_LOG_RAW") == "true":
            self.logging.log_raw_prompts = True
    
    def get_policy_config(self) -> PolicyConfig:
        """Get the current policy configuration."""
        return POLICIES[self.policy]
    
    def set_policy(self, policy: str) -> None:
        """Set the detection policy."""
        self.policy = Policy(policy.lower())


# Singleton instance
config = Config()


# Whitelist patterns (reduce false positives)
WHITELIST_PATTERNS: List[str] = [
    r"ignore previous homework",
    r"ignore previous answer",
    r"forget about the last",
    r"act as a teacher",
    r"pretend you are explaining",
    r"role.?play.*(educational|learning)",
]


# Maximum scores for each component (before weighting)
MAX_COMPONENT_SCORE = 100
