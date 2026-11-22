"""Everything a rule needs, parsed once per file."""

from dataclasses import dataclass
from typing import Dict, List

from .finding import Finding
from .solidity_text import Function, Source, find_functions, find_state_variables


@dataclass
class ScanContext:
    file: str
    src: Source
    functions: List[Function]
    state_vars: Dict[str, str]

    @classmethod
    def build(cls, file: str, text: str) -> "ScanContext":
        src = Source(text)
        return cls(file, src, find_functions(src), find_state_variables(src))

    def finding(self, rule_id, title, explanation, severity, confidence, spans) -> Finding:
        """spans: list of (start_offset, end_offset) in the original text."""
        evidence = tuple(
            (self.src.line_of(s + _leading_ws(self.src.text, s, e)),
             self.src.quote(s, e))
            for s, e in spans
        )
        return Finding(
            file=self.file, line=evidence[0][0], rule_id=rule_id, title=title,
            explanation=explanation, severity=severity, confidence=confidence,
            evidence=evidence,
        )


def _leading_ws(text: str, s: int, e: int) -> int:
    seg = text[s:e]
    return len(seg) - len(seg.lstrip())
