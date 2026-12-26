"""SSH and auth.log security analyzer package."""

from analyzer.detector import detect_threats
from analyzer.parser import parse_log_text, parse_log_file
from analyzer.pipeline import analyze_text

__all__ = [
    "analyze_text",
    "detect_threats",
    "parse_log_file",
    "parse_log_text",
]
