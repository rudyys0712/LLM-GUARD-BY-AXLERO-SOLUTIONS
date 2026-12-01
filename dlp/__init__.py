"""Role 4 - LLM-Guard Data Loss Prevention Package."""

from dlp.input_sanitizer import sanitize_input
from dlp.output_validator import validate_output

__all__ = ["sanitize_input", "validate_output"]
