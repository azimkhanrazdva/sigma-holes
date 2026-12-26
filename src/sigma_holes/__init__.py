"""Find exclusions in Sigma rules that an attacker can satisfy."""

from sigma_holes.judge import Finding, inspect
from sigma_holes.rules import Rule, RuleError, load_rules

__version__ = "0.1.0"
__all__ = ["Finding", "Rule", "RuleError", "inspect", "load_rules"]
