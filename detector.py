"""Layered detection engine: Sigma rules + CLI normalizer/decoder + anomaly scorer."""
from __future__ import annotations

import base64
import math
import re
from dataclasses import dataclass, field
from pathlib import PureWindowsPath

UNICODE_DASHES = str.maketrans({
    "\u2010": "-",
    "\u2011": "-",
    "\u2012": "-",
    "\u2013": "-",
    "\u2014": "-",
    "\u2015": "-",
    "\u2212": "-",
})
ENCODED_SWITCH_FULL = "encodedcommand"
B64_TOKEN_RE = re.compile(r"^[A-Za-z0-9+/]{16,}={0,2}$")
POWERSHELL_ORIGINALS = {"powershell.exe", "pwsh.dll"}
POWERSHELL_IMAGES = {"powershell.exe", "pwsh.exe"}


@dataclass
class DetectionResult:
    case: str
    sigma_hit: bool
    normalizer_hit: bool
    anomaly_hit: bool
    anomaly_score: int
    decoded_payload: str | None = None
    reasons: list[str] = field(default_factory=list)

    @property
    def detected(self) -> bool:
        return self.sigma_hit or self.normalizer_hit or self.anomaly_hit


def split_args(command_line: str) -> list[str]:
    """Split a Windows CommandLine into whitespace-delimited tokens, dropping the exe."""
    text = command_line.strip()
    if not text:
        return []
    if text[0] in ('"', "'"):
        quote = text[0]
        end = text.find(quote, 1)
        rest = text[end + 1 :] if end != -1 else ""
    else:
        parts = text.split(None, 1)
        rest = parts[1] if len(parts) > 1 else ""
    return rest.split()


def normalize_token(token: str) -> str:
    """Strip quotes and normalize Unicode dashes or leading slashes to '-'."""
    cleaned = token.strip().strip("\"'").translate(UNICODE_DASHES)
    if cleaned.startswith("/"):
        cleaned = "-" + cleaned[1:]
    return cleaned


def is_encoded_command_switch(token: str) -> bool:
    """Return True if token is a valid PowerShell -EncodedCommand switch or abbreviation."""
    norm = normalize_token(token).lower()
    if not norm.startswith("-") or len(norm) < 2:
        return False
    flag = norm[1:]
    return flag == "ec" or ENCODED_SWITCH_FULL.startswith(flag)


def looks_like_base64(token: str) -> bool:
    """Return True if token matches Base64 charset and is not a plain alphabetic identifier."""
    cleaned = token.strip().strip("\"'")
    return bool(B64_TOKEN_RE.match(cleaned)) and not cleaned.isalpha()


def decode_utf16le_b64(token: str) -> str | None:
    """Decode a Base64 UTF-16LE token if it yields readable text."""
    cleaned = token.strip().strip("\"'")
    if len(cleaned) < 8 or not looks_like_base64(cleaned):
        return None
    padded = cleaned + "=" * (-len(cleaned) % 4)
    try:
        raw = base64.b64decode(padded, validate=True)
        if len(raw) % 2 != 0:
            return None
        decoded = raw.decode("utf-16le")
    except Exception:
        return None
    if not decoded or not all(ch.isprintable() or ch in "\r\n\t" for ch in decoded):
        return None
    return decoded


def shannon_entropy(text: str) -> float:
    """Calculate Shannon entropy (bits per character) for a string."""
    if not text:
        return 0.0
    counts: dict[str, int] = {}
    for ch in text:
        counts[ch] = counts.get(ch, 0) + 1
    length = len(text)
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


def check_binary_mismatch(event: dict) -> bool:
    """Detect renamed PowerShell binaries via Image vs OriginalFileName."""
    image = str(event.get("Image", "")).strip()
    orig = str(event.get("OriginalFileName", "")).strip().lower()
    if not image or orig not in POWERSHELL_ORIGINALS:
        return False
    image_name = PureWindowsPath(image).name.lower()
    return image_name not in POWERSHELL_IMAGES


def analyze_event(event: dict, sigma_hits: set[str] | None = None) -> DetectionResult:
    """Evaluate one Sysmon-style event across Sigma, normalizer/decoder, and anomaly layers."""
    case = str(event.get("case", ""))
    cmd = str(event.get("CommandLine", ""))
    tokens = split_args(cmd)
    args_text = " ".join(tokens)

    sigma_hit = bool(sigma_hits and case in sigma_hits)
    reasons: list[str] = []
    if sigma_hit:
        reasons.append("sigma_rule")

    # Layer 2: Canonical CLI normalizer + UTF-16LE Base64 payload decoder
    has_enc_switch = any(is_encoded_command_switch(tok) for tok in tokens)
    decoded_payload: str | None = None
    has_b64_token = False
    for tok in tokens:
        cleaned = tok.strip().strip("\"'")
        if looks_like_base64(cleaned):
            has_b64_token = True
            decoded = decode_utf16le_b64(cleaned)
            if decoded is not None:
                decoded_payload = decoded
                break

    mismatch = check_binary_mismatch(event)
    normalizer_hit = (has_enc_switch and (decoded_payload is not None or has_b64_token)) or (
        mismatch and (has_enc_switch or has_b64_token)
    )
    if has_enc_switch and decoded_payload is not None:
        reasons.append("normalized_encoded_cmd_decoded")
    elif has_enc_switch and has_b64_token:
        reasons.append("normalized_encoded_cmd_b64")
    if mismatch:
        reasons.append("binary_rename_mismatch")

    # Layer 3: Lightweight heuristic/entropy anomaly scorer
    score = 0
    if mismatch:
        score += 35
    if any(ch in args_text for ch in ("\u2010", "\u2011", "\u2012", "\u2013", "\u2014", "\u2015", "\u2212")):
        score += 25
        reasons.append("unicode_dash")
    if any(len(tok.strip().strip("\"'")) >= 24 and looks_like_base64(tok) for tok in tokens):
        score += 30
        reasons.append("long_b64_token")
    if len(args_text) >= 24 and shannon_entropy(args_text) >= 4.5:
        score += 20
        reasons.append("high_entropy")
    norm_lower = [normalize_token(t).lower() for t in tokens]
    if any(t in ("-nop", "-noprofile") for t in norm_lower) and any(t in ("-w", "-windowstyle") for t in norm_lower):
        score += 20
        reasons.append("hidden_window_flags")

    anomaly_hit = score >= 45
    return DetectionResult(
        case=case,
        sigma_hit=sigma_hit,
        normalizer_hit=normalizer_hit,
        anomaly_hit=anomaly_hit,
        anomaly_score=score,
        decoded_payload=decoded_payload,
        reasons=reasons,
    )
