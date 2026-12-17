# RelayGraph Auditor

**NTLM relay attack surface audit — map every SMB, LDAP and AD CS (ESC8) relay path offline and get the minimum remediation set that closes them.**

**Offline NTLM relay surface & relay-path graph auditor** — by Priyanshu Kumar Thakur.

NTLM relay is still one of the fastest routes from a foothold to domain
compromise: poison LLMNR/NBNS/mDNS or coerce a machine account
(PrinterBug/Spooler, PetitPotam/EFSRPC, DFSCoerce, WebDAV), then relay the
authentication to a target that does not require signing — SMB without
required signing, LDAP without signing/channel binding, or AD CS HTTP
enrollment without Extended Protection for Authentication (ESC8).

## Why this exists (uniqueness)

Existing tooling falls into two camps:

- **Attack tools** that perform live relaying against real targets.
- **Flat checkers** (scanner plugins, signing enumerators) that print a list
  of hosts with SMB signing disabled.

Neither answers the defender's actual questions from an inventory you
already collected:

1. **Which complete relay paths exist?** RelayGraph builds the full graph:
   every capture/coercion source → every feasible relay target, per protocol
   (SMB, LDAP, ADCS-HTTP), excluding self-relay/reflection.
2. **Which targets matter most?** Role-weighted feasibility scoring
   (domain controller / certificate authority ≫ workstation), with
   SMBv1/NTLMv1 penalties and honest `conditional` verdicts for unknown or
   "channel binding when supported" states instead of false certainty.
3. **What is the smallest set of fixes that breaks every path?** A greedy
   minimum-remediation set cover over the path graph, ordered so the first
   change gives the largest risk reduction — e.g. 5 fixes breaking all 28
   modelled paths in the sample network, instead of a 28-item checklist.

It is **purely offline**: no sockets, no scanning, no traffic. It analyses
inventory you already have, so it is safe to run anywhere, including CI
(`--fail-on high` exits 2 as a hardening gate).

## Usage

```bash
python3 relaygraph_auditor.py --demo                 # built-in sample network
python3 relaygraph_auditor.py examples/sample_hosts.json
python3 relaygraph_auditor.py inventory.csv --format md
python3 relaygraph_auditor.py nmap-smb.txt           # nmap smb-security-mode output
python3 relaygraph_auditor.py netexec.txt            # NetExec/CrackMapExec SMB lines
python3 relaygraph_auditor.py hosts.json --format json --fail-on high
```

Input formats are auto-detected: JSON (list, or `{"hosts": [...]}`), CSV,
nmap `smb-security-mode` text, and NetExec SMB enumeration lines.

### Inventory fields (JSON/CSV)

| Field | Values |
|---|---|
| `name`, `ip` | host identity |
| `role` | `domain_controller`, `certificate_authority`, `database`, `file_server`, `exchange`, `server`, `workstation` |
| `smb_signing`, `ldap_signing`, `adcs_epa` | `required` / `enabled` / `disabled` / `unknown` |
| `ldap_channel_binding` | `always` / `when_supported` / `never` / `unknown` |
| `smb1`, `ntlm_v1`, `adcs_http_enrollment` | booleans |
| `coercion` | any of `spooler`, `efsrpc`, `dfscoerce`, `webdav`, `shadowcoerce` |
| `capture` | any of `llmnr`, `nbns`, `mdns`, `wpad`, `dhcpv6` |

Key modelling decisions, deliberately conservative:

- SMB signing **enabled but not required is relayable** — only `required` blocks.
- LDAP relay is blocked by required signing **or** channel binding `always`;
  `when_supported` is `conditional` (relay works from clients omitting CBT).
- AD CS HTTP enrollment without required EPA is ESC8-feasible.
- Unknown states are reported as `conditional`, never silently assumed safe.

## Example output

```
RelayGraph Auditor v1.0.0 — offline NTLM relay surface audit
Hosts: 5   Rating: CRITICAL   Relay paths: 28   Worst path score: 83/100

Endpoints (worst first):
  [FEASIBLE   ] CA01             ADCS-HTTP score= 83  AD CS HTTP enrollment with EPA disabled (ESC8)
               fix: Require EPA on the enrollment web service or disable HTTP enrollment
  [FEASIBLE   ] DC01             LDAP      score= 80  LDAP signing enabled, channel binding never
               fix: Require LDAP signing (LDAPServerIntegrity=2) and LdapEnforceChannelBinding=2
  ...
Top relay paths (source --vector--> target):
  DC01 --coerce:spooler--> CA01 [ADCS-HTTP] feasible score=83
  FS01 --capture:llmnr--> DC01 [LDAP] feasible score=80
  ...
Minimum remediation set (greedy set cover, apply in order):
  1. harden-target:CA01:SMB  (breaks 7 paths, 21 remain)
  2. harden-target:CA01:ADCS-HTTP  (breaks 7 paths, 14 remain)
  3. harden-target:DC01:LDAP  (breaks 6 paths, 8 remain)
  4. harden-target:FS01:SMB  (breaks 5 paths, 3 remain)
  5. harden-target:WS-1042:SMB  (breaks 3 paths, 0 remain)
```

## Tests

```bash
python3 -m unittest discover -s tests -v   # 31 tests, stdlib only
```

## Scope & safety

Defensive auditing of your own (or authorised) environment's exported
configuration. The tool performs no network activity and contains no relay
or coercion implementation.

## Who is this for

Pentesters scoping relay risk without sending traffic, and Windows/AD defenders deciding where to enforce SMB signing, LDAP channel binding and EPA first.

**Keywords:** NTLM relay, SMB signing, LDAP channel binding, AD CS ESC8, EPA extended protection, relay attack paths, Active Directory hardening, network security audit.

Built by Priyanshu Kumar Thakur — https://gravion-ux.github.io/portfolio/

## License

MIT — Priyanshu Kumar Thakur
