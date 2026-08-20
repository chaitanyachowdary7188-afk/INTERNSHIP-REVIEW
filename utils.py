"""
utils.py - Utility Functions for AI URL Safety Checker
=====================================================
This module contains helper functions used across the application,
including GPU detection, color utilities, and date/time formatting.
"""

import re
from datetime import datetime


# ──────────────────────────────────────────────
#  GPU Detection (NVIDIA CUDA via PyTorch)
# ──────────────────────────────────────────────

def detect_gpu():
    """
    Check if an NVIDIA GPU with CUDA support is available.

    Returns:
        tuple: (bool, str) - (is_cuda_available, display_message)

    Example:
        >>> available, msg = detect_gpu()
        >>> print(msg)
        'GPU: NVIDIA CUDA Enabled' or 'GPU: CPU Mode'
    """
    try:
        import torch
        if torch.cuda.is_available():
            gpu_name = torch.cuda.get_device_name(0)
            return True, f"GPU: NVIDIA CUDA Enabled ({gpu_name})"
        else:
            return False, "GPU: CPU Mode"
    except ImportError:
        # PyTorch not installed — fall back to CPU mode
        return False, "GPU: CPU Mode (PyTorch not installed)"


# ──────────────────────────────────────────────
#  URL Validation
# ──────────────────────────────────────────────

def is_valid_url(url):
    """
    Basic check to see if the input looks like a URL.

    Args:
        url (str): The URL string to validate.

    Returns:
        bool: True if the string resembles a URL, False otherwise.
    """
    pattern = re.compile(
        r'^(https?://)?'                # optional scheme
        r'('
        r'([a-zA-Z0-9-]+\.)+[a-zA-Z]{2,}'  # domain
        r'|'
        r'\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}'  # or IP
        r')'
        r'(:\d+)?'                      # optional port
        r'(/[^\s]*)?$'                  # optional path
    )
    return bool(pattern.match(url.strip()))


# ──────────────────────────────────────────────
#  Color Utilities
# ──────────────────────────────────────────────

# Cybersecurity dark-theme color palette
COLORS = {
    # Background shades
    "bg_dark":       "#0a0e17",
    "bg_medium":     "#111827",
    "bg_light":      "#1e293b",
    "bg_card":       "#162032",

    # Accent colors
    "accent_cyan":   "#00d4ff",
    "accent_blue":   "#3b82f6",
    "accent_purple": "#8b5cf6",

    # Status colors
    "safe":          "#10b981",     # green
    "suspicious":    "#f59e0b",     # yellow/amber
    "malicious":     "#ef4444",     # red

    # Text colors
    "text_primary":  "#e2e8f0",
    "text_secondary":"#94a3b8",
    "text_muted":    "#64748b",

    # Borders
    "border":        "#1e3a5f",
    "border_glow":   "#00d4ff",
}


def get_risk_color(classification):
    """
    Return the appropriate color for a risk classification.

    Args:
        classification (str): One of 'SAFE', 'SUSPICIOUS', or 'MALICIOUS'.

    Returns:
        str: Hex color code.
    """
    mapping = {
        "SAFE":       COLORS["safe"],
        "SUSPICIOUS": COLORS["suspicious"],
        "MALICIOUS":  COLORS["malicious"],
    }
    return mapping.get(classification, COLORS["text_primary"])


# ──────────────────────────────────────────────
#  Date/Time Formatting
# ──────────────────────────────────────────────

def get_formatted_datetime():
    """
    Return the current date and time in a human-readable format.

    Returns:
        str: e.g. '10 Jul 2026, 09:30:15 AM'
    """
    return datetime.now().strftime("%d %b %Y, %I:%M:%S %p")


def get_iso_datetime():
    """
    Return the current date and time in ISO format.

    Returns:
        str: e.g. '2026-07-10T09:30:15'
    """
    return datetime.now().isoformat(timespec='seconds')
