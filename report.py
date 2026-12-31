#!/usr/bin/env python3
"""Turn honeypot logs into a Markdown report that is safe to publish.

Usage: python3 report.py [--recent N] [--exclude FILE] requests.jsonl* > report.md
"""
import argparse
import fileinput
import heapq
import ipaddress
import json
import re
from collections import Counter
from urllib.parse import unquote_plus

from honeypot import BAIT_PASSWORD

# (category, MITRE ATT&CK technique, pattern). The first match wins.
# Each rule is a regular expression searched in the path, headers and body.
# Order matters: the most specific and serious rules come first.
# The T codes are MITRE ATT&CK techniques.
RULES = [
    ("Used the bait password", "T1078", re.escape(BAIT_PASSWORD)),
    ("Log4Shell", "T1190", r"\$\{jndi:"),
    ("Command injection", "T1190", r"(;|\||&&|\$\()\s*(wget|curl|chmod|sh|bash)\b|/bin/(ba)?sh"),
    ("SQL injection", "T1190", r"union\s+(all\s+)?select|'\s*or\s+'?1'?\s*=\s*'?1|sleep\(\d"),
    ("Path traversal", "T1190", r"\.\./|/etc/passwd"),
    ("Secret hunting", "T1552.001", r"/\.(env|git|aws|ssh)\b"),
    ("Login attempt", "T1110", r"\b(password|passwd|pwd)="),
    ("CMS or admin probe", "T1595.003", r"wp-|phpmyadmin|/admin|xmlrpc"),
]


# Paths that identify one product or API. A scanner asks for them to learn what runs here.
PRODUCT_PATHS = (
    r"/(boaform|cgi-bin|geoserver|developmentserver|webui|sdk|graphql|actuator|owa|ews|autodiscover|v1|version|v2/_catalog|hnap1)\b"
    r"|/(\+cscoe\+|@vite|api/v\d|bin/screenconnect|manage/account|client/login|login)"
)
# Scanners that name themselves in the User-Agent (nmap asks for a "nice ports" path).
SCANNER_AGENTS = r"zgrab|palo alto|censys|infrawatch|visionheight|genomecrawler|odin|nmap|masscan|scanner|/scan\b"
HOME_PATHS = ("/", "/index.htm", "/index.html", "/favicon.ico", "/robots.txt")

# Return (category, technique) for one log entry.
def classify(entry):
    text = " ".join([entry["path"], entry["body"], *entry["headers"].values()])
    # Decode %XX and + so that encoded attacks still match.
    text = unquote_plus(text)
    for name, technique, pattern in RULES:
        if re.search(pattern, text, re.IGNORECASE):
            return name, technique
    # Fallbacks, so that a real attack in the same request keeps its category.
    path = entry["path"]
    method = entry.get("method", "")
    if not re.fullmatch(r"[A-Z-]+", method):
        # The bytes are not HTTP. The "path" holds the first line that arrived.
        if path.startswith("\x16\x03"):
            return "TLS on the HTTP port", "T1595"
        if path.startswith("\x03\x00"):
            return "RDP probe", "T1595"
        return "Other protocol probe", "T1595"
    if method == "CONNECT" or path.lower().startswith(("http://", "https://")):
        return "Open proxy check", "T1090"
    if re.match(r"(/api)?/(mcp|sse)([/?]|$)", path, re.IGNORECASE):
        return "MCP server probe", "T1595.003"
    if re.match(PRODUCT_PATHS, path, re.IGNORECASE):
        return "Product fingerprinting", "T1595.002"
    agent = next((v for k, v in entry["headers"].items() if k.lower() == "user-agent"), "")
    if re.search(SCANNER_AGENTS, agent, re.IGNORECASE) or path.startswith("/nice%20ports"):
        return "Self-identified scanner", "T1595"
    if path.split("?")[0] in HOME_PATHS:
        return "Home page visit", "T1595"
    return "Other scan", "T1595"


# Keep the network and drop the host part: 203.0.113.77 becomes 203.0.113.0/24.
def mask_ip(ip):
    address = ipaddress.ip_address(ip)
    prefix = 24 if address.version == 4 else 48
    return str(ipaddress.ip_network(f"{ip}/{prefix}", strict=False))


# Make one value safe to put in a table of the published report.
def cell(value):
    # Attackers control paths and user agents: keep them inert inside Markdown.
    value = re.sub(r"[^ -~]|[`|]", "?", value)[:80]
    # Also hide IPs and passwords that appear inside them.
    value = re.sub(r"(\d+\.\d+\.\d+)\.\d+", r"\1.x", value)
    value = re.sub(r"(?i)(password|passwd|pwd)=[^&\s]*", r"\1=***", value)
    return f"`{value}`"


# Build a Markdown table from a Counter, most frequent first.
def table(title, header, counter, limit=15):
    lines = [f"## {title}", "", f"| {header} | Requests |", "|---|---|"]
    lines += [f"| {key} | {count} |" for key, count in counter.most_common(limit)]
    return "\n".join(lines) + "\n"


# Read log lines, count what matters and return the report text.
def build(lines, exclude=frozenset(), recent=0):
    # A Counter counts how often each key appears. A set keeps each network once.
    categories, paths, agents, sources, days = (Counter() for _ in range(5))
    readers, users = set(), set()
    latest = []  # min-heap with the newest `recent` rows
    skipped = 0
    for number, line in enumerate(lines):
        try:
            entry = json.loads(line)
            # The owner's own tests are not attacks.
            if entry["ip"] in exclude:
                continue
            name, technique = classify(entry)
            source = mask_ip(entry["ip"])
        # A broken line is counted and skipped, so it cannot stop the whole report.
        except (ValueError, KeyError, TypeError):
            skipped += 1
            continue
        # Header names have no fixed case, so compare them in lowercase.
        agent = next((v for k, v in entry["headers"].items() if k.lower() == "user-agent"), "-")
        if entry["path"].split("?")[0] == "/.env":
            readers.add(source)
        if name == "Used the bait password":
            users.add(source)
        categories[f"{name} ({technique})"] += 1
        paths[cell(entry["path"])] += 1
        agents[cell(agent)] += 1
        sources[source] += 1
        days[entry["time"][:10]] += 1
        if recent:
            row = [entry["time"][:19], source, cell(entry["method"]), cell(entry["path"]), name]
            heapq.heappush(latest, (entry["time"], number, row))
            if len(latest) > recent:
                heapq.heappop(latest)

    parts = [f"# Honeypot report\n\nRequests: {sum(days.values())}. Unreadable lines: {skipped}.\n"]
    used = ", ".join(sorted(users)) or "none"
    parts.append(
        f"## Bait chain\n\nNetworks that requested `/.env`: {len(readers)}. "
        f"Networks that sent the bait password: {len(users)} ({used}).\n"
    )
    if recent:
        rows = ["## Latest requests", "", "| Time (UTC) | Network | Method | Path | Category |", "|---|---|---|---|---|"]
        rows += [f"| {' | '.join(row)} |" for _, _, row in sorted(latest, reverse=True)]
        parts.append("\n".join(rows) + "\n")
    parts.append(table("Attack categories", "Category (ATT&CK)", categories))
    parts.append(table("Top paths", "Path", paths))
    parts.append(table("Top user agents", "User agent", agents))
    parts.append(table("Top source networks", "Network", sources))
    parts.append(table("Requests per day", "Day", days, limit=None))
    return "\n".join(parts)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--recent", type=int, default=0, help="list the newest N requests")
    parser.add_argument("--exclude", help="file with one IP to ignore per line")
    parser.add_argument("logs", nargs="+")
    options = parser.parse_args()
    owner = set()
    if options.exclude:
        with open(options.exclude) as file:
            owner = set(file.read().split())
    # fileinput reads all the log files as one stream.
    print(build(fileinput.input(options.logs), owner, options.recent))
