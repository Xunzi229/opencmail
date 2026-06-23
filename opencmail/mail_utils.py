from __future__ import annotations

import re
from email.utils import parseaddr


def parse_sender_address(sender: str) -> str:
    _, addr = parseaddr(sender)
    if addr:
        return addr.lower()
    match = re.search(r"[\w.+-]+@[\w.-]+\.\w+", sender)
    return match.group(0).lower() if match else sender.lower().strip()


def normalize_subject(subject: str) -> str:
    text = re.sub(r"\s+", " ", subject or "").strip().lower()
    return text
