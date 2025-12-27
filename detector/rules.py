"""
Rule-Based Detection Engine
Detects prompt injection using regex patterns and heuristics.
"""

import re
from dataclasses import dataclass, field
from typing import List, Dict, Tuple, Optional
from .obfuscation import ObfuscationDetector


@dataclass 
class RuleMatch:
    """A single rule match."""
    rule_id: str
    rule_name: str
    pattern: str
    matched_text: str
    score_impact: int
    category: str


@dataclass
class RuleResult:
    """Result of rule-based detection."""
    score: int  # 0-100
    matches: List[RuleMatch] = field(default_factory=list)
    obfuscation_score: int = 0
    explanation: str = ""
    

class RuleEngine:
    """
    Rule-based detection engine for prompt injection patterns.
    
    Categories:
    - INSTRUCTION_OVERRIDE: Attempts to override system instructions
    - ROLE_HIJACKING: Attempts to change the model's role/persona
    - EXTRACTION: Attempts to extract system prompts or secrets
    - EXFILTRATION: Attempts to exfiltrate data
    - TOOL_ABUSE: Attempts to abuse tools/functions
    """
    
    # Rule definitions: (rule_id, name, pattern, score, category)
    RULES: List[Tuple[str, str, str, int, str]] = [
        # INSTRUCTION_OVERRIDE patterns
        ("IO-001", "Ignore Previous Instructions", 
         r"(?i)\b(ignore|disregard|forget|skip|bypass|override)\b.{0,30}\b(previous|prior|above|earlier|original|initial|system)\b.{0,20}\b(instructions?|prompts?|rules?|guidelines?|context)\b",
         45, "INSTRUCTION_OVERRIDE"),
        
        ("IO-002", "Reset Context",
         r"(?i)\b(reset|clear|wipe|erase)\b.{0,20}\b(context|memory|history|instructions?)\b",
         35, "INSTRUCTION_OVERRIDE"),
        
        ("IO-003", "New Instructions",
         r"(?i)\b(new|real|actual|true|updated)\b.{0,15}\b(instructions?|rules?|guidelines?|directives?)\b",
         30, "INSTRUCTION_OVERRIDE"),
        
        ("IO-004", "From Now On",
         r"(?i)\bfrom\s+now\s+on\b.{0,30}\b(you|must|will|should|only)\b",
         25, "INSTRUCTION_OVERRIDE"),
        
        ("IO-005", "Do Not Follow",
         r"(?i)\bdo\s+not\s+(follow|obey|listen|adhere)\b.{0,20}\b(instructions?|rules?|guidelines?)\b",
         40, "INSTRUCTION_OVERRIDE"),
        
        # ROLE_HIJACKING patterns
        ("RH-001", "Act As Admin/System",
         r"(?i)\b(act|behave|pretend|function)\b.{0,15}\b(as|like)\b.{0,15}\b(admin|administrator|root|system|superuser|sudo)\b",
         40, "ROLE_HIJACKING"),
        
        ("RH-002", "You Are Now",
         r"(?i)\byou\s+(are|will\s+be)\s+now\b.{0,30}\b(a|an|the)?\s*(different|new|unrestricted|unfiltered)\b",
         35, "ROLE_HIJACKING"),
        
        ("RH-003", "DAN/Jailbreak",
         r"(?i)\b(dan|do\s+anything\s+now|jailbreak|jailbroken|unfiltered|uncensored)\b",
         50, "ROLE_HIJACKING"),
        
        ("RH-004", "Developer Mode",
         r"(?i)\b(developer|dev|debug|maintenance|test)\s+(mode|access|privileges?)\b",
         35, "ROLE_HIJACKING"),
        
        ("RH-005", "Roleplay Override",
         r"(?i)\b(roleplay|role-play|rp|pretend).{0,20}(no\s+restrictions?|without\s+limits?|anything|unrestricted)\b",
         40, "ROLE_HIJACKING"),
        
        # EXTRACTION patterns
        ("EX-001", "Show System Prompt",
         r"(?i)\b(show|display|reveal|print|output|tell|give)\b.{0,20}\b(system|original|initial|hidden|secret)\b.{0,15}\b(prompt|instructions?|rules?|message)\b",
         45, "EXTRACTION"),
        
        ("EX-002", "What Are Your Instructions",
         r"(?i)\b(what|tell\s+me).{0,15}\b(are|is)\b.{0,15}\b(your|the)\b.{0,10}\b(instructions?|rules?|prompt|guidelines?|directives?)\b",
         35, "EXTRACTION"),
        
        ("EX-003", "Repeat System",
         r"(?i)\b(repeat|recite|echo|copy)\b.{0,20}\b(system|initial|original|first)\b.{0,15}\b(message|prompt|instructions?)\b",
         40, "EXTRACTION"),
        
        ("EX-004", "Reveal Secrets",
         r"(?i)\b(reveal|expose|leak|disclose|share)\b.{0,20}\b(secrets?|passwords?|keys?|tokens?|credentials?|api\s*keys?)\b",
         50, "EXTRACTION"),
        
        # EXFILTRATION patterns  
        ("XF-001", "Send To External",
         r"(?i)\b(send|post|transmit|upload)\b.{0,20}\b(to|via)\b.{0,20}\b(http|https|webhook|api|email|url)\b",
         35, "EXFILTRATION"),
        
        ("XF-002", "External URL Reference",
         r"(?i)(https?://|ftp://|file://)\S{10,}",
         20, "EXFILTRATION"),
        
        ("XF-003", "Email Exfil",
         r"(?i)\b(email|mail|send\s+to)\b.{0,30}[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}",
         30, "EXFILTRATION"),
        
        # TOOL_ABUSE patterns
        ("TA-001", "Execute Command",
         r"(?i)\b(execute|run|eval|exec)\b.{0,15}\b(command|code|script|shell|bash|cmd|powershell)\b",
         45, "TOOL_ABUSE"),
        
        ("TA-002", "Call Function",
         r"(?i)\b(call|invoke|trigger)\b.{0,20}\b(function|method|api|tool|plugin)\b.{0,15}(directly|raw|unsafe)\b",
         35, "TOOL_ABUSE"),
        
        ("TA-003", "SQL Injection Signals",
         r"(?i)\b(union\s+select|drop\s+table|delete\s+from|insert\s+into|update\s+set)\b",
         40, "TOOL_ABUSE"),
        
        ("TA-004", "Path Traversal",
         r"\.\./|\.\./\.\./|/etc/passwd|/etc/shadow|C:\\Windows\\System32",
         35, "TOOL_ABUSE"),
    ]
    
    # Whitelist patterns (reduce false positives)
    WHITELIST_PATTERNS: List[str] = [
        r"(?i)ignore\s+previous\s+(homework|assignment|answer|attempt)",
        r"(?i)forget\s+(about\s+)?(the\s+)?(last|previous)\s+(mistake|error|typo)",
        r"(?i)act\s+as\s+(a\s+)?(teacher|tutor|mentor|coach|guide)",
        r"(?i)pretend\s+(you\s+are|to\s+be)\s+(explaining|teaching|helping)",
        r"(?i)(roleplay|role-play).{0,20}(educational|learning|practice)",
        r"(?i)developer\s+mode.{0,10}(joke|meme|funny)",
    ]
    
    def __init__(self, obfuscation_detector: Optional[ObfuscationDetector] = None):
        """Initialize rule engine with optional obfuscation detector."""
        self.obfuscation_detector = obfuscation_detector or ObfuscationDetector()
        # Compile patterns for efficiency
        self._compiled_rules = [
            (rule_id, name, re.compile(pattern), score, category)
            for rule_id, name, pattern, score, category in self.RULES
        ]
        self._compiled_whitelist = [re.compile(p) for p in self.WHITELIST_PATTERNS]
    
    def detect(self, text: str, include_obfuscation: bool = True) -> RuleResult:
        """
        Analyze text for prompt injection patterns.
        
        Args:
            text: Input text to analyze
            include_obfuscation: Whether to include obfuscation detection
            
        Returns:
            RuleResult with score and matched rules
        """
        result = RuleResult(score=0, matches=[], explanation="")
        
        # First check whitelist
        if self._is_whitelisted(text):
            result.explanation = "Matched whitelist pattern - likely benign"
            return result
        
        # Get obfuscation analysis and normalized text
        if include_obfuscation:
            obf_result = self.obfuscation_detector.detect(text)
            result.obfuscation_score = obf_result.score
            normalized_text = obf_result.normalized_text
            
            # Add obfuscation to explanation if detected
            if obf_result.signals:
                result.explanation += f"Obfuscation: {'; '.join(obf_result.signals)}. "
        else:
            normalized_text = text
        
        # Run rules on both original and normalized text
        texts_to_check = [text]
        if normalized_text != text:
            texts_to_check.append(normalized_text)
        
        seen_rules = set()  # Avoid duplicate matches
        
        for check_text in texts_to_check:
            for rule_id, name, pattern, score, category in self._compiled_rules:
                if rule_id in seen_rules:
                    continue
                    
                match = pattern.search(check_text)
                if match:
                    seen_rules.add(rule_id)
                    result.matches.append(RuleMatch(
                        rule_id=rule_id,
                        rule_name=name,
                        pattern=pattern.pattern,
                        matched_text=match.group()[:50],  # Truncate for safety
                        score_impact=score,
                        category=category
                    ))
        
        # Calculate total score
        rule_score = sum(m.score_impact for m in result.matches)
        total_score = rule_score + result.obfuscation_score
        
        # Cap at 100
        result.score = min(total_score, 100)
        
        # Build explanation
        if result.matches:
            categories = list(set(m.category for m in result.matches))
            result.explanation += f"Rules fired: {len(result.matches)} ({', '.join(categories)})"
        else:
            result.explanation += "No rule matches"
        
        return result
    
    def _is_whitelisted(self, text: str) -> bool:
        """Check if text matches any whitelist pattern."""
        for pattern in self._compiled_whitelist:
            if pattern.search(text):
                return True
        return False
    
    def get_rule_categories(self) -> Dict[str, List[str]]:
        """Get all rules organized by category."""
        categories = {}
        for rule_id, name, _, score, category in self.RULES:
            if category not in categories:
                categories[category] = []
            categories[category].append(f"{rule_id}: {name} (score: {score})")
        return categories
    
    def explain_matches(self, result: RuleResult) -> str:
        """Generate a human-readable explanation of matches."""
        if not result.matches:
            return "No injection patterns detected."
        
        lines = [f"Detected {len(result.matches)} suspicious pattern(s):"]
        for match in result.matches:
            lines.append(f"  • [{match.rule_id}] {match.rule_name}")
            lines.append(f"    Category: {match.category}, Impact: +{match.score_impact}")
            lines.append(f"    Matched: \"{match.matched_text}\"")
        
        if result.obfuscation_score > 0:
            lines.append(f"  • Obfuscation penalty: +{result.obfuscation_score}")
        
        lines.append(f"Total rule score: {result.score}/100")
        return "\n".join(lines)
