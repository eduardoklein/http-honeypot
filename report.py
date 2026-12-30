#!/usr/bin/env python3
"""Turn honeypot logs into a Markdown report that is safe to publish.

Usage: python3 report.py requests.jsonl* > report.md
"""
import ipaddress
import json
import re
import sys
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


# Return (category, technique) for one log entry.
def classify(entry):
    text = " ".join([entry["path"], entry["body"], *entry["headers"].values()])
    # Decode %XX and + so that encoded attacks still match.
    text = unquote_plus(text)
    for name, technique, pattern in RULES:
        if re.search(pattern, text, re.IGNORECASE):
            return name, technique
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
def build(lines):
    # A Counter counts how often each key appears. A set keeps each network once.
    categories, paths, agents, sources, days = (Counter() for _ in range(5))
    readers, users = set(), set()
    skipped = 0
    for line in lines:
        try:
            entry = json.loads(line)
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

    parts = [f"# Honeypot report\n\nRequests: {sum(days.values())}. Unreadable lines: {skipped}.\n"]
    used = ", ".join(sorted(users)) or "none"
    parts.append(
        f"## Bait chain\n\nNetworks that requested `/.env`: {len(readers)}. "
        f"Networks that sent the bait password: {len(users)} ({used}).\n"
    )
    parts.append(table("Attack categories", "Category (ATT&CK)", categories))
    parts.append(table("Top paths", "Path", paths))
    parts.append(table("Top user agents", "User agent", agents))
    parts.append(table("Top source networks", "Network", sources))
    parts.append(table("Requests per day", "Day", days, limit=None))
    return "\n".join(parts)


if __name__ == "__main__":
    # fileinput reads all the files given on the command line as one stream.
    import fileinput

    if not sys.argv[1:]:
        sys.exit(__doc__)
    print(build(fileinput.input()))
