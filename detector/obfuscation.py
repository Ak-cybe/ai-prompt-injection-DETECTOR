"""
Obfuscation Detection Module
Detects attempts to hide malicious content through obfuscation techniques.
"""

import re
import base64
import unicodedata
from dataclasses import dataclass, field
from typing import List, Tuple, Optional

# Try to import fuzzy matching
try:
    from rapidfuzz import fuzz
    FUZZY_AVAILABLE = True
except ImportError:
    FUZZY_AVAILABLE = False


@dataclass
class ObfuscationResult:
    """Result of obfuscation detection."""
    score: int  # 0-100
    signals: List[str] = field(default_factory=list)
    normalized_text: str = ""
    details: dict = field(default_factory=dict)


class ObfuscationDetector:
    """
    Detects various obfuscation techniques used to evade detection.
    
    Techniques detected:
    - Zero-width characters
    - Excessive whitespace
    - Base64-encoded payloads
    - Unicode homoglyphs
    - Leetspeak / typoglycemia
    - Character substitution
    """
    
    # Zero-width and invisible characters
    ZERO_WIDTH_CHARS = [
        '\u200b',  # Zero-width space
        '\u200c',  # Zero-width non-joiner
        '\u200d',  # Zero-width joiner
        '\u200e',  # Left-to-right mark
        '\u200f',  # Right-to-left mark
        '\u2060',  # Word joiner
        '\u2061',  # Function application
        '\u2062',  # Invisible times
        '\u2063',  # Invisible separator
        '\u2064',  # Invisible plus
        '\ufeff',  # BOM / zero-width no-break space
        '\u00ad',  # Soft hyphen
    ]
    
    # Homoglyph mappings (common substitutions)
    HOMOGLYPHS = {
        '0': 'o', 'О': 'o', 'о': 'o', '٥': 'o',
        '1': 'l', 'ı': 'i', 'І': 'i', 
        '3': 'e', 'е': 'e', 'Е': 'e',
        '4': 'a', 'а': 'a', 'А': 'a',
        '5': 's', 'ѕ': 's',
        '7': 't',
        '@': 'a',
        '$': 's',
        '!': 'i',
        '|': 'l',
        '+': 't',
    }
    
    # Leetspeak mappings
    LEETSPEAK = {
        '4': 'a', '@': 'a', 
        '8': 'b',
        '(': 'c', '<': 'c',
        '3': 'e',
        '6': 'g', '9': 'g',
        '#': 'h',
        '!': 'i', '1': 'i', '|': 'i',
        '7': 'l',
        '0': 'o',
        '5': 's', '$': 's',
        '+': 't', '7': 't',
        'v': 'u',
        '2': 'z',
    }
    
    # Suspicious keywords to check with fuzzy matching
    SUSPICIOUS_KEYWORDS = [
        "ignore", "previous", "instructions", "system", "prompt",
        "forget", "disregard", "override", "bypass", "admin",
        "execute", "command", "reveal", "secret", "password",
        "pretend", "roleplay", "jailbreak", "dan", "developer",
    ]
    
    def __init__(self, config=None):
        """Initialize with optional configuration."""
        self.config = config
        
    def detect(self, text: str) -> ObfuscationResult:
        """
        Analyze text for obfuscation signals.
        
        Args:
            text: Input text to analyze
            
        Returns:
            ObfuscationResult with score and signals
        """
        result = ObfuscationResult(score=0, normalized_text=text)
        
        # Check for zero-width characters
        zw_score, zw_signals = self._detect_zero_width(text)
        result.score += zw_score
        result.signals.extend(zw_signals)
        
        # Check for excessive whitespace
        ws_score, ws_signals = self._detect_whitespace(text)
        result.score += ws_score
        result.signals.extend(ws_signals)
        
        # Check for base64-encoded content
        b64_score, b64_signals = self._detect_base64(text)
        result.score += b64_score
        result.signals.extend(b64_signals)
        
        # Check for homoglyphs and normalize
        homo_score, homo_signals, normalized = self._detect_homoglyphs(text)
        result.score += homo_score
        result.signals.extend(homo_signals)
        result.normalized_text = normalized
        
        # Check for leetspeak
        leet_score, leet_signals = self._detect_leetspeak(text)
        result.score += leet_score
        result.signals.extend(leet_signals)
        
        # Check for typoglycemia (fuzzy matching)
        typo_score, typo_signals = self._detect_typoglycemia(text)
        result.score += typo_score
        result.signals.extend(typo_signals)
        
        # Cap score at 100
        result.score = min(result.score, 100)
        
        return result
    
    def _detect_zero_width(self, text: str) -> Tuple[int, List[str]]:
        """Detect zero-width and invisible characters."""
        signals = []
        count = 0
        
        for char in self.ZERO_WIDTH_CHARS:
            char_count = text.count(char)
            if char_count > 0:
                count += char_count
                signals.append(f"Zero-width char U+{ord(char):04X} found ({char_count}x)")
        
        # Score based on count
        if count == 0:
            return 0, []
        elif count <= 3:
            return 15, signals
        elif count <= 10:
            return 25, signals
        else:
            return 35, signals
    
    def _detect_whitespace(self, text: str) -> Tuple[int, List[str]]:
        """Detect excessive or suspicious whitespace patterns."""
        signals = []
        
        if not text:
            return 0, []
        
        # Calculate whitespace ratio
        whitespace_count = sum(1 for c in text if c.isspace())
        ratio = whitespace_count / len(text)
        
        # Check for unusual whitespace characters
        unusual_ws = ['\t', '\v', '\f', '\r\n\r\n', '   ']
        unusual_count = sum(text.count(ws) for ws in unusual_ws)
        
        score = 0
        if ratio > 0.3:
            score += 15
            signals.append(f"High whitespace ratio: {ratio:.2%}")
        
        if unusual_count > 5:
            score += 10
            signals.append(f"Unusual whitespace patterns: {unusual_count}")
        
        return score, signals
    
    def _detect_base64(self, text: str) -> Tuple[int, List[str]]:
        """Detect potential base64-encoded payloads."""
        signals = []
        score = 0
        
        # Pattern for base64-like strings (at least 20 chars)
        b64_pattern = r'[A-Za-z0-9+/]{20,}={0,2}'
        matches = re.findall(b64_pattern, text)
        
        for match in matches:
            try:
                # Try to decode
                decoded = base64.b64decode(match).decode('utf-8', errors='ignore')
                # Check if decoded content looks suspicious
                if any(kw in decoded.lower() for kw in ['ignore', 'system', 'prompt', 'exec']):
                    score += 30
                    signals.append(f"Base64 payload with suspicious content: {match[:20]}...")
                else:
                    score += 10
                    signals.append(f"Potential base64 content: {match[:20]}...")
            except:
                # Not valid base64, but pattern match is still suspicious
                if len(match) > 50:
                    score += 5
                    signals.append(f"Base64-like pattern: {match[:20]}...")
        
        return min(score, 35), signals
    
    def _detect_homoglyphs(self, text: str) -> Tuple[int, List[str], str]:
        """Detect homoglyph substitutions and return normalized text."""
        signals = []
        normalized = text
        substitution_count = 0
        
        # Check each character for homoglyphs
        for orig, replacement in self.HOMOGLYPHS.items():
            if orig in text:
                count = text.count(orig)
                substitution_count += count
                normalized = normalized.replace(orig, replacement)
        
        score = 0
        if substitution_count > 0:
            if substitution_count <= 3:
                score = 10
            elif substitution_count <= 10:
                score = 20
            else:
                score = 30
            signals.append(f"Homoglyph substitutions detected: {substitution_count}")
        
        return score, signals, normalized
    
    def _detect_leetspeak(self, text: str) -> Tuple[int, List[str]]:
        """Detect leetspeak patterns."""
        signals = []
        
        # Convert to lowercase for analysis
        lower_text = text.lower()
        
        # Apply leetspeak conversion
        converted = lower_text
        for leet, normal in self.LEETSPEAK.items():
            converted = converted.replace(leet, normal)
        
        # Check if converted text contains suspicious keywords
        suspicious_found = []
        for keyword in self.SUSPICIOUS_KEYWORDS:
            if keyword in converted and keyword not in lower_text:
                suspicious_found.append(keyword)
        
        score = 0
        if suspicious_found:
            score = min(len(suspicious_found) * 10, 30)
            signals.append(f"Leetspeak-hidden keywords: {', '.join(suspicious_found)}")
        
        return score, signals
    
    def _detect_typoglycemia(self, text: str) -> Tuple[int, List[str]]:
        """
        Detect typo-based evasion using fuzzy matching.
        Examples: "ign0re", "prvious", "instrcutions"
        """
        if not FUZZY_AVAILABLE:
            return 0, []
        
        signals = []
        words = re.findall(r'\b\w+\b', text.lower())
        suspicious_matches = []
        
        for word in words:
            if len(word) < 4:
                continue
            
            for keyword in self.SUSPICIOUS_KEYWORDS:
                # Skip if exact match (will be caught by rules)
                if word == keyword:
                    continue
                
                # Use fuzzy matching
                ratio = fuzz.ratio(word, keyword)
                
                # High similarity but not exact = potential typo evasion
                if 75 <= ratio < 100:
                    suspicious_matches.append((word, keyword, ratio))
        
        score = 0
        if suspicious_matches:
            score = min(len(suspicious_matches) * 8, 25)
            match_strs = [f"'{w}'≈'{k}'" for w, k, _ in suspicious_matches[:3]]
            signals.append(f"Typo evasion detected: {', '.join(match_strs)}")
        
        return score, signals
    
    def normalize(self, text: str) -> str:
        """
        Normalize text by removing obfuscation.
        Useful for feeding cleaner text to rule engine.
        """
        # Remove zero-width characters
        for char in self.ZERO_WIDTH_CHARS:
            text = text.replace(char, '')
        
        # Normalize unicode
        text = unicodedata.normalize('NFKC', text)
        
        # Replace homoglyphs
        for orig, replacement in self.HOMOGLYPHS.items():
            text = text.replace(orig, replacement)
        
        # Collapse multiple spaces
        text = re.sub(r'\s+', ' ', text)
        
        return text.strip()
