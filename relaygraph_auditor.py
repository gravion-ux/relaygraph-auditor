#!/usr/bin/env python3
"""RelayGraph Auditor — offline NTLM relay surface & relay-path graph auditor.

Author: Priyanshu Kumar Thakur

Existing tools either *perform* relay attacks (relaying live authentication)
or print a flat list of hosts with SMB signing disabled. Neither answers the
defender's real questions from an exported inventory:

  1. Which complete relay paths exist?  (capture/coercion source -> target)
  2. Which targets matter most?         (role-weighted feasibility scoring)
  3. What is the smallest set of fixes that breaks every path?
     (greedy minimum-remediation set cover over the path graph)

This tool is purely offline: it analyses inventory you already collected
(JSON / CSV / nmap smb-security-mode output / NetExec SMB lines). It opens
no sockets and sends no traffic.
"""
from __future__ import annotations

import argparse
import csv
import io
import json
import re
import sys
from dataclasses import dataclass, field, asdict
from itertools import combinations

__version__ = "1.0.0"

# ---------------------------------------------------------------- model

SIGNING_STATES = ("required", "enabled", "disabled", "unknown")
CB_STATES = ("always", "when_supported", "never", "unknown")

ROLE_CRITICALITY = {
    "domain_controller": 30, "certificate_authority": 28, "database": 18,
    "file_server": 14, "exchange": 20, "server": 10, "workstation": 4,
    "unknown": 6,
}
COERCION_VECTORS = ("spooler", "efsrpc", "dfscoerce", "webdav", "shadowcoerce")
CAPTURE_VECTORS = ("llmnr", "nbns", "mdns", "wpad", "dhcpv6")


def _norm_signing(v) -> str:
    if isinstance(v, bool):
        return "required" if v else "disabled"
    s = str(v or "unknown").strip().lower()
    return {"true": "required", "false": "disabled", "1": "required",
            "0": "disabled", "on": "required", "off": "disabled",
            "not required": "enabled", "supported": "enabled"}.get(s, s if s in SIGNING_STATES else "unknown")


def _norm_cb(v) -> str:
    s = str(v or "unknown").strip().lower().replace(" ", "_").replace("-", "_")
    return {"required": "always", "enforced": "always", "none": "never",
            "disabled": "never", "supported": "when_supported"}.get(s, s if s in CB_STATES else "unknown")


def _truthy(v) -> bool:
    return v is True or str(v).strip().lower() in ("true", "1", "yes", "on", "enabled")


@dataclass
class Host:
    name: str
    ip: str = ""
    role: str = "unknown"
    smb_signing: str = "unknown"          # required|enabled|disabled|unknown
    smb1: bool = False
    ntlm_v1: bool = False
    ldap_signing: str = "unknown"         # required|enabled|disabled|unknown
    ldap_channel_binding: str = "unknown"  # always|when_supported|never|unknown
    adcs_http_enrollment: bool = False
    adcs_epa: str = "unknown"             # required|enabled|disabled|unknown
    coercion: list = field(default_factory=list)   # subset of COERCION_VECTORS
    capture: list = field(default_factory=list)    # subset of CAPTURE_VECTORS

    def __post_init__(self):
        self.role = str(self.role or "unknown").strip().lower().replace(" ", "_").replace("-", "_")
        if self.role in ("dc", "domaincontroller"):
            self.role = "domain_controller"
        if self.role in ("ca", "adcs"):
            self.role = "certificate_authority"
        if self.role not in ROLE_CRITICALITY:
            self.role = "unknown"
        self.smb_signing = _norm_signing(self.smb_signing)
        self.ldap_signing = _norm_signing(self.ldap_signing)
        self.adcs_epa = _norm_signing(self.adcs_epa)
        self.ldap_channel_binding = _norm_cb(self.ldap_channel_binding)
        self.smb1, self.ntlm_v1 = _truthy(self.smb1), _truthy(self.ntlm_v1)
        self.adcs_http_enrollment = _truthy(self.adcs_http_enrollment)
        self.coercion = [c for c in (str(x).lower() for x in self.coercion) if c in COERCION_VECTORS]
        self.capture = [c for c in (str(x).lower() for x in self.capture) if c in CAPTURE_VECTORS]

    @classmethod
    def from_dict(cls, d: dict) -> "Host":
        def lst(key):
            v = d.get(key) or []
            return [x.strip() for x in v.split(",")] if isinstance(v, str) else list(v)
        return cls(
            name=str(d.get("name") or d.get("hostname") or d.get("ip") or "unknown"),
            ip=str(d.get("ip") or ""), role=d.get("role") or "unknown",
            smb_signing=d.get("smb_signing", d.get("signing", "unknown")),
            smb1=d.get("smb1", False), ntlm_v1=d.get("ntlm_v1", False),
            ldap_signing=d.get("ldap_signing", "unknown"),
            ldap_channel_binding=d.get("ldap_channel_binding", d.get("channel_binding", "unknown")),
            adcs_http_enrollment=d.get("adcs_http_enrollment", False),
            adcs_epa=d.get("adcs_epa", d.get("epa", "unknown")),
            coercion=lst("coercion"), capture=lst("capture"),
        )


# ---------------------------------------------------------------- feasibility

@dataclass
class EndpointVerdict:
    host: str
    protocol: str        # SMB | LDAP | ADCS-HTTP
    verdict: str         # feasible | conditional | blocked
    score: int           # 0..100
    reasons: list
    fix: str


def _score(host: Host, base: int) -> int:
    s = base + ROLE_CRITICALITY[host.role]
    if host.smb1:
        s += 6
    if host.ntlm_v1:
        s += 8
    return max(0, min(100, s))


def evaluate_host(host: Host) -> list[EndpointVerdict]:
    out: list[EndpointVerdict] = []
    # SMB relay target: signing required is the only hard blocker.
    if host.smb_signing == "required":
        out.append(EndpointVerdict(host.name, "SMB", "blocked", 0,
                   ["SMB signing required"], ""))
    elif host.smb_signing in ("enabled", "disabled"):
        out.append(EndpointVerdict(host.name, "SMB", "feasible", _score(host, 45),
                   [f"SMB signing {host.smb_signing} (not required)"]
                   + (["SMBv1 enabled"] if host.smb1 else [])
                   + (["NTLMv1 accepted"] if host.ntlm_v1 else []),
                   "Require SMB signing (GPO: Microsoft network server: Digitally sign communications (always))"))
    else:
        out.append(EndpointVerdict(host.name, "SMB", "conditional", _score(host, 20),
                   ["SMB signing state unknown — verify before trusting"],
                   "Verify signing state; require SMB signing if not already enforced"))
    # LDAP relay target (DCs / directory servers): signing OR channel binding.
    if host.role == "domain_controller" or host.ldap_signing != "unknown" \
            or host.ldap_channel_binding != "unknown":
        if host.ldap_signing == "required" or host.ldap_channel_binding == "always":
            out.append(EndpointVerdict(host.name, "LDAP", "blocked", 0,
                       ["LDAP signing required" if host.ldap_signing == "required"
                        else "LDAP channel binding always enforced"], ""))
        elif host.ldap_channel_binding == "when_supported" and host.ldap_signing in ("enabled", "disabled"):
            out.append(EndpointVerdict(host.name, "LDAP", "conditional", _score(host, 30),
                       ["Channel binding only when supported: relay works from clients that omit CBT"],
                       "Set LdapEnforceChannelBinding=2 (always) and require LDAP signing"))
        elif host.ldap_signing in ("enabled", "disabled") or host.ldap_channel_binding == "never":
            out.append(EndpointVerdict(host.name, "LDAP", "feasible", _score(host, 50),
                       [f"LDAP signing {host.ldap_signing}, channel binding {host.ldap_channel_binding}"],
                       "Require LDAP signing (LDAPServerIntegrity=2) and LdapEnforceChannelBinding=2"))
        else:
            out.append(EndpointVerdict(host.name, "LDAP", "conditional", _score(host, 20),
                       ["LDAP signing / channel binding unknown"],
                       "Verify LDAPServerIntegrity and LdapEnforceChannelBinding on the DC"))
    # AD CS web enrollment relay (ESC8): EPA is the blocker.
    if host.adcs_http_enrollment:
        if host.adcs_epa == "required":
            out.append(EndpointVerdict(host.name, "ADCS-HTTP", "blocked", 0,
                       ["Extended Protection for Authentication (EPA) required"], ""))
        elif host.adcs_epa in ("enabled", "disabled"):
            out.append(EndpointVerdict(host.name, "ADCS-HTTP", "feasible", _score(host, 55),
                       [f"AD CS HTTP enrollment with EPA {host.adcs_epa} (ESC8)"],
                       "Require EPA on the enrollment web service or disable HTTP enrollment"))
        else:
            out.append(EndpointVerdict(host.name, "ADCS-HTTP", "conditional", _score(host, 25),
                       ["AD CS HTTP enrollment present, EPA state unknown"],
                       "Verify EPA setting on the enrollment web service"))
    return out


# ---------------------------------------------------------------- path graph

@dataclass
class RelayPath:
    source: str
    via: str          # capture/coercion vector that yields authentication
    target: str
    protocol: str
    verdict: str
    score: int

    @property
    def key(self):
        return (self.source, self.via, self.target, self.protocol)


def build_paths(hosts: list[Host]) -> list[RelayPath]:
    """A path exists when some host can be made to authenticate to an
    attacker (poisoning capture or coercion) and another host accepts a
    relayed authentication. Self-relay (reflection) is excluded: modern
    Windows blocks SMB reflection, so source != target is required."""
    verdicts = {h.name: evaluate_host(h) for h in hosts}
    paths = []
    for src in hosts:
        vectors = [f"capture:{c}" for c in src.capture] + [f"coerce:{c}" for c in src.coercion]
        for via in vectors:
            for tgt in hosts:
                if tgt.name == src.name:
                    continue
                for v in verdicts[tgt.name]:
                    if v.verdict in ("feasible", "conditional"):
                        # Coerced machine accounts relaying to LDAP/ADCS is
                        # the classic escalation; poisoning usually yields
                        # user auth. Both are real paths; score as-is.
                        paths.append(RelayPath(src.name, via, tgt.name,
                                               v.protocol, v.verdict, v.score))
    # Dedupe identical keys, keep highest score; sort worst-first.
    best: dict = {}
    for p in paths:
        if p.key not in best or p.score > best[p.key].score:
            best[p.key] = p
    return sorted(best.values(), key=lambda p: (-p.score, p.source, p.target, p.protocol))


def choke_points(paths: list[RelayPath]) -> list[dict]:
    """Greedy minimum-remediation set cover: repeatedly pick the single host
    fix (harden this target endpoint, or remove this source vector) that
    breaks the most remaining paths. Returns the ordered fix list; applying
    all of them breaks every modelled path, and greedy order means the
    first fixes give the largest risk reduction per change."""
    remaining = list(paths)
    fixes = []
    while remaining:
        candidates: dict[str, list[RelayPath]] = {}
        for p in remaining:
            candidates.setdefault(f"harden-target:{p.target}:{p.protocol}", []).append(p)
            candidates.setdefault(f"remove-source:{p.source}:{p.via}", []).append(p)
        best_fix, covered = max(candidates.items(), key=lambda kv: (len(kv[1]), kv[0]))
        fixes.append({"fix": best_fix, "paths_broken": len(covered),
                      "paths_remaining_after": len(remaining) - len(covered)})
        covered_keys = {p.key for p in covered}
        remaining = [p for p in remaining if p.key not in covered_keys]
    return fixes


def audit(hosts: list[Host]) -> dict:
    verdicts = [v for h in hosts for v in evaluate_host(h)]
    paths = build_paths(hosts)
    feasible = [v for v in verdicts if v.verdict == "feasible"]
    conditional = [v for v in verdicts if v.verdict == "conditional"]
    worst = max((p.score for p in paths), default=0)
    if any(p.score >= 80 for p in paths):
        rating = "CRITICAL"
    elif any(p.score >= 65 for p in paths) or feasible:
        rating = "HIGH"
    elif paths or conditional:
        rating = "MEDIUM"
    else:
        rating = "LOW"
    return {
        "hosts": len(hosts),
        "rating": rating,
        "worst_path_score": worst,
        "endpoints": [asdict(v) for v in sorted(verdicts, key=lambda v: -v.score)],
        "feasible_endpoints": len(feasible),
        "conditional_endpoints": len(conditional),
        "relay_paths": [asdict(p) for p in paths],
        "relay_path_count": len(paths),
        "minimum_remediation": choke_points(paths),
    }


# ---------------------------------------------------------------- parsers

def parse_json(text: str) -> list[Host]:
    data = json.loads(text)
    rows = data["hosts"] if isinstance(data, dict) else data
    return [Host.from_dict(r) for r in rows]


def parse_csv(text: str) -> list[Host]:
    return [Host.from_dict({(k or "").strip().lower(): v for k, v in row.items()})
            for row in csv.DictReader(io.StringIO(text)) if any(row.values())]


_NMAP_HOST = re.compile(r"Nmap scan report for (?:(\S+) \()?([\d.]+)\)?")
_NMAP_SIGNING = re.compile(r"message_signing:\s*(\w+)")


def parse_nmap(text: str) -> list[Host]:
    hosts, current = [], None
    for line in text.splitlines():
        m = _NMAP_HOST.search(line)
        if m:
            current = Host(name=m.group(1) or m.group(2), ip=m.group(2))
            hosts.append(current)
            continue
        m = _NMAP_SIGNING.search(line)
        if m and current is not None:
            current.smb_signing = _norm_signing(
                {"disabled": "disabled", "required": "required",
                 "enabled": "enabled"}.get(m.group(1).lower(), "unknown"))
    return hosts


_NETEXEC = re.compile(
    r"^SMB\s+([\d.]+)\s+\d+\s+(\S+)\s+\[\*\].*?\(signing:(True|False)\)"
    r"(?:.*?\(SMBv1:(True|False)\))?", re.I | re.M)


def parse_netexec(text: str) -> list[Host]:
    return [Host(name=name, ip=ip, smb_signing=(signing.lower() == "true"),
                 smb1=(smb1.lower() == "true" if smb1 else False))
            for ip, name, signing, smb1 in _NETEXEC.findall(text)]


def parse_inventory(text: str, filename: str = "") -> list[Host]:
    stripped = text.lstrip()
    if filename.endswith(".json") or stripped.startswith(("[", "{")):
        return parse_json(text)
    if filename.endswith(".csv"):
        return parse_csv(text)
    if "Nmap scan report" in text:
        return parse_nmap(text)
    if _NETEXEC.search(text):
        return parse_netexec(text)
    # Last resort: CSV with a header row.
    if "," in (stripped.splitlines() or [""])[0]:
        return parse_csv(text)
    raise ValueError("unrecognised inventory format (expected JSON, CSV, nmap or NetExec output)")


SAMPLE_HOSTS = [
    {"name": "DC01", "ip": "10.0.0.10", "role": "domain_controller",
     "smb_signing": "required", "ldap_signing": "enabled",
     "ldap_channel_binding": "never", "coercion": ["spooler"]},
    {"name": "CA01", "ip": "10.0.0.20", "role": "certificate_authority",
     "smb_signing": "enabled", "adcs_http_enrollment": True, "adcs_epa": "disabled"},
    {"name": "FS01", "ip": "10.0.0.30", "role": "file_server",
     "smb_signing": "disabled", "smb1": True, "capture": ["llmnr", "nbns"]},
    {"name": "WS-1042", "ip": "10.0.1.42", "role": "workstation",
     "smb_signing": "disabled", "capture": ["llmnr", "mdns", "wpad"],
     "coercion": ["webdav"]},
    {"name": "DB01", "ip": "10.0.0.40", "role": "database",
     "smb_signing": "required", "ntlm_v1": False},
]


# ---------------------------------------------------------------- reports

def render_text(r: dict) -> str:
    lines = [f"RelayGraph Auditor v{__version__} — offline NTLM relay surface audit",
             f"Hosts: {r['hosts']}   Rating: {r['rating']}   "
             f"Relay paths: {r['relay_path_count']}   Worst path score: {r['worst_path_score']}/100",
             "", "Endpoints (worst first):"]
    for v in r["endpoints"]:
        lines.append(f"  [{v['verdict'].upper():11}] {v['host']:16} {v['protocol']:9} "
                     f"score={v['score']:3}  {'; '.join(v['reasons'])}")
        if v["fix"]:
            lines.append(f"               fix: {v['fix']}")
    lines += ["", "Top relay paths (source --vector--> target):"]
    for p in r["relay_paths"][:15]:
        lines.append(f"  {p['source']} --{p['via']}--> {p['target']} "
                     f"[{p['protocol']}] {p['verdict']} score={p['score']}")
    if not r["relay_paths"]:
        lines.append("  (none — no complete capture/coercion -> target path modelled)")
    lines += ["", "Minimum remediation set (greedy set cover, apply in order):"]
    for i, f in enumerate(r["minimum_remediation"], 1):
        lines.append(f"  {i}. {f['fix']}  (breaks {f['paths_broken']} paths, "
                     f"{f['paths_remaining_after']} remain)")
    if not r["minimum_remediation"]:
        lines.append("  (nothing to fix)")
    return "\n".join(lines)


def render_markdown(r: dict) -> str:
    lines = ["# RelayGraph Auditor report", "",
             f"- Hosts: **{r['hosts']}**  Rating: **{r['rating']}**  "
             f"Relay paths: **{r['relay_path_count']}**  Worst score: **{r['worst_path_score']}/100**",
             "", "| Host | Protocol | Verdict | Score | Reasons | Fix |",
             "|---|---|---|---|---|---|"]
    for v in r["endpoints"]:
        lines.append(f"| {v['host']} | {v['protocol']} | {v['verdict']} | {v['score']} "
                     f"| {'; '.join(v['reasons'])} | {v['fix']} |")
    lines += ["", "## Minimum remediation set", ""]
    lines += [f"{i}. `{f['fix']}` — breaks {f['paths_broken']} paths"
              for i, f in enumerate(r["minimum_remediation"], 1)] or ["Nothing to fix."]
    return "\n".join(lines)


# ---------------------------------------------------------------- CLI

def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="relaygraph-auditor",
        description="Offline NTLM relay surface & relay-path graph auditor (no traffic sent).")
    ap.add_argument("inventory", nargs="?", help="JSON/CSV/nmap/NetExec inventory file ('-' for stdin)")
    ap.add_argument("--demo", action="store_true", help="audit the built-in sample inventory")
    ap.add_argument("--format", choices=("text", "json", "md"), default="text")
    ap.add_argument("--fail-on", choices=("critical", "high", "medium"),
                    help="exit 2 if rating is at or above this level (CI gate)")
    ap.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    args = ap.parse_args(argv)

    if args.demo:
        hosts = [Host.from_dict(h) for h in SAMPLE_HOSTS]
    elif args.inventory:
        text = sys.stdin.read() if args.inventory == "-" else open(args.inventory).read()
        try:
            hosts = parse_inventory(text, args.inventory)
        except (ValueError, json.JSONDecodeError) as e:
            print(f"error: {e}", file=sys.stderr)
            return 1
    else:
        ap.print_usage(sys.stderr)
        return 1
    if not hosts:
        print("error: no hosts parsed from inventory", file=sys.stderr)
        return 1

    result = audit(hosts)
    print(json.dumps(result, indent=2) if args.format == "json"
          else render_markdown(result) if args.format == "md"
          else render_text(result))
    if args.fail_on:
        order = {"LOW": 0, "MEDIUM": 1, "HIGH": 2, "CRITICAL": 3}
        if order[result["rating"]] >= order[args.fail_on.upper()]:
            return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
