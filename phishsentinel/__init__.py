"""PhishSentinel deterministic core: parser and forensic tool agents.

The full multi-agent system (ML, RAG, LLM agents, LangGraph workflow) lives in the notebook.
"""
from importlib.metadata import PackageNotFoundError, version as _version

from .text import normalize, normalize_with_map, extract_urls, parse_input, registered_domain
from .forensics import (header_forensics, url_intel, content_forensics, brand_lookalike,
                        rule_logodds, sigmoid, analyze_signals)
from .iocs import defang, extract_iocs
from .injection import injection_signals, spotlight, SPOTLIGHT_INSTRUCTION
from .conformal import ConformalClassifier, RiskControlledRouter

__all__ = ["normalize", "normalize_with_map", "extract_urls", "parse_input", "registered_domain",
           "header_forensics", "url_intel", "content_forensics", "brand_lookalike",
           "rule_logodds", "sigmoid", "analyze_signals", "defang", "extract_iocs",
           "injection_signals", "spotlight", "SPOTLIGHT_INSTRUCTION",
           "ConformalClassifier", "RiskControlledRouter"]

try:
    __version__ = _version("phishsentinel")
except PackageNotFoundError:  # running from a source checkout without pip install
    __version__ = "0+unknown"
