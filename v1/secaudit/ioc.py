"""IOC (indicator of compromise) database loader and matcher.

Database vendored from smartchainark/skill-security-audit (MIT License,
Copyright (c) 2026 smartchainark) — SlowMist ClawHub threat intelligence.
"""
import json
import os
from typing import Any

import re2 as re


class IOCDatabase:
    def __init__(self, db_path: str | None = None):
        if db_path is None:
            db_path = os.path.join(os.path.dirname(__file__), "ioc_database.json")
        self.ips: set[str] = set()
        self.domains: set[str] = set()
        self.url_patterns: list[tuple[Any, str]] = []
        self.hashes: set[str] = set()
        self._load(db_path)

    def _load(self, path: str):
        with open(path, encoding="utf-8") as f:
            data = json.load(f)
        for entry in data.get("malicious_ips", []):
            self.ips.add(entry["ip"])
        for entry in data.get("malicious_domains", []):
            self.domains.add(entry["domain"])
        for entry in data.get("malicious_url_patterns", []):
            try:
                self.url_patterns.append((re.compile(entry["pattern"]), entry.get("context", "")))
            except re.error:
                pass
        for entry in data.get("malicious_hashes", []):
            self.hashes.add(entry["sha256"].lower())

    def match_line(self, line: str) -> list[dict]:
        hits = []
        for ip in self.ips:
            if ip in line:
                hits.append({"kind": "ip", "value": ip})
        for domain in self.domains:
            if domain in line:
                hits.append({"kind": "domain", "value": domain})
        for pat, context in self.url_patterns:
            if pat.search(line):
                hits.append({"kind": "url_pattern", "value": pat.pattern, "context": context})
        return hits
