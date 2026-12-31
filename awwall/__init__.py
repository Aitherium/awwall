"""awwall: egress allowlist and kernel blocklist that fails closed."""

__version__ = "0.2.0"

import ipaddress
import json
import re
from pathlib import Path
from typing import List, NamedTuple, Optional, Tuple, Union

VALID_RULE_TYPES = ("exact", "domain", "glob", "cidr")
VALID_DEFAULT_ACTIONS = ("deny", "allow")

HOSTS_BLOCK_BEGIN = "# BEGIN AWWALL MANAGED BLOCKLIST"
HOSTS_BLOCK_END = "# END AWWALL MANAGED BLOCKLIST"

_TABLE_NAME_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{0,63}$")
_CONSECUTIVE_ESCAPED_STARS = re.compile(r"(?:\\\*)+")


class AllowRule(NamedTuple):
    pattern: str
    rule_type: str
    description: str = ""


class DenyRule(NamedTuple):
    pattern: str
    rule_type: str
    description: str = ""


Rule = Union[AllowRule, DenyRule]


def _has_control_or_whitespace(text: str) -> bool:
    return any(ch.isspace() or ord(ch) < 32 or ord(ch) == 127 for ch in text)


def _clean_comment(text: str) -> str:
    return " ".join(str(text or "").replace("\r", " ").replace("\n", " ").split())


def is_ip_or_cidr(value: str) -> bool:
    """Return True if *value* is a valid IPv4/IPv6 address or CIDR network."""
    text = value.strip()
    if text.startswith("[") and text.endswith("]"):
        text = text[1:-1]
    if not text:
        return False
    try:
        ipaddress.ip_network(text, strict=False)
        return True
    except ValueError:
        return False


def normalize_cidr(value: str) -> str:
    """Normalize an IPv4/IPv6 address or CIDR to canonical prefix notation."""
    text = value.strip()
    if text.startswith("[") and text.endswith("]"):
        text = text[1:-1]
    return str(ipaddress.ip_network(text, strict=False))


def _validate_rule_fields(pattern: object, rule_type: object) -> Tuple[str, str]:
    if not isinstance(pattern, str) or not pattern.strip():
        raise ValueError("Each rule must have pattern and rule_type")
    if not isinstance(rule_type, str) or not rule_type:
        raise ValueError("Each rule must have pattern and rule_type")
    if rule_type not in VALID_RULE_TYPES:
        raise ValueError(f"Invalid rule_type: {rule_type}")
    cleaned = pattern.strip()
    if _has_control_or_whitespace(cleaned):
        raise ValueError(
            f"Invalid rule pattern (contains whitespace or control chars): {pattern!r}"
        )
    if rule_type == "cidr":
        cleaned = normalize_cidr(cleaned)
    elif rule_type == "domain":
        cleaned = cleaned.lstrip(".").rstrip(".")
        if not cleaned:
            raise ValueError(f"Invalid empty domain pattern: {pattern!r}")
    else:
        cleaned = cleaned.rstrip(".")
        if not cleaned:
            raise ValueError(f"Invalid empty rule pattern: {pattern!r}")
    return cleaned, rule_type


def _validate_description(description: object) -> str:
    if description is None:
        return ""
    if not isinstance(description, str):
        raise ValueError("Rule description must be a string")
    if "\n" in description or "\r" in description or "\x00" in description:
        raise ValueError("Rule description must not contain newlines or NUL bytes")
    return description


def merge_hosts_file(existing_text: str, block_text: str) -> str:
    """Idempotently splice a managed awwall block into /etc/hosts text."""
    pattern = re.compile(
        r"\n?" + re.escape(HOSTS_BLOCK_BEGIN) + r".*?" + re.escape(HOSTS_BLOCK_END) + r"\n?",
        re.DOTALL,
    )
    cleaned = pattern.sub("\n", existing_text)
    cleaned = cleaned.rstrip("\n") + "\n" if cleaned.strip() else ""
    block_clean = block_text.strip()
    if not block_clean:
        return cleaned
    if cleaned:
        return f"{cleaned}\n{block_clean}\n"
    return f"{block_clean}\n"


class Policy:
    def __init__(
        self,
        rules: Optional[List[AllowRule]] = None,
        deny_rules: Optional[List[DenyRule]] = None,
        default_action: str = "deny",
    ):
        if default_action not in VALID_DEFAULT_ACTIONS:
            raise ValueError(f"Invalid default_action: {default_action}")
        self.rules: List[AllowRule] = list(rules) if rules else []
        self.deny_rules: List[DenyRule] = list(deny_rules) if deny_rules else []
        self.default_action: str = default_action

    @classmethod
    def from_dict(cls, data):
        if not isinstance(data, dict):
            raise ValueError("Policy must be a dictionary")
        rules_data = data.get("rules", [])
        if not isinstance(rules_data, list):
            raise ValueError("rules must be a list")
        deny_data = data.get("deny_rules", [])
        if not isinstance(deny_data, list):
            raise ValueError("deny_rules must be a list")
        default_action = data.get("default_action", "deny")
        if default_action not in VALID_DEFAULT_ACTIONS:
            raise ValueError(f"Invalid default_action: {default_action}")

        rules: List[AllowRule] = []
        for rule_dict in rules_data:
            if not isinstance(rule_dict, dict):
                raise ValueError("Each rule must be a dictionary")
            pattern, rule_type = _validate_rule_fields(
                rule_dict.get("pattern"), rule_dict.get("rule_type")
            )
            description = _validate_description(rule_dict.get("description", ""))
            rules.append(AllowRule(pattern, rule_type, description))

        deny_rules: List[DenyRule] = []
        for rule_dict in deny_data:
            if not isinstance(rule_dict, dict):
                raise ValueError("Each deny rule must be a dictionary")
            pattern, rule_type = _validate_rule_fields(
                rule_dict.get("pattern"), rule_dict.get("rule_type")
            )
            description = _validate_description(rule_dict.get("description", ""))
            deny_rules.append(DenyRule(pattern, rule_type, description))

        return cls(rules=rules, deny_rules=deny_rules, default_action=default_action)

    @classmethod
    def load_default(cls, path=None):
        """The policy at ``path`` or ``~/.awwall/policy.json`` (the file the CLI writes).

        A missing file is an EMPTY policy, which denies every host: a policy question
        that cannot be answered must not answer 'yes'. A file that exists but cannot be
        parsed raises, so a typo never silently opens the wall.
        """
        p = Path(path) if path else Path.home() / ".awwall" / "policy.json"
        if not p.exists() and not p.is_symlink():
            return cls([])
        with open(p, encoding="utf-8") as f:
            return cls.from_dict(json.load(f))

    def check(self, host: str) -> Tuple[bool, Optional[Rule]]:
        if not isinstance(host, str):
            return False, None
        host = host.strip().lower()
        if not host or _has_control_or_whitespace(host):
            return False, None
        # Normalize DNS trailing dot(s) so `example.com.` cannot bypass deny rules.
        if not is_ip_or_cidr(host):
            host = host.rstrip(".")
            if not host or host.startswith(".") or ".." in host:
                return False, None
        # Explicit deny rules ALWAYS take precedence over allow rules and default_action.
        for rule in self.deny_rules:
            if self._rule_matches(host, rule):
                return False, rule
        for rule in self.rules:
            if self._rule_matches(host, rule):
                return True, rule
        if self.default_action == "allow":
            return True, None
        return False, None

    def _rule_matches(self, host: str, rule: Rule) -> bool:
        pattern = rule.pattern.strip().lower()
        if rule.rule_type == "exact":
            return host == pattern.rstrip(".")
        elif rule.rule_type == "domain":
            dom = pattern.lstrip(".").rstrip(".")
            if not dom:
                return False
            return host == dom or host.endswith("." + dom)
        elif rule.rule_type == "glob":
            glob_pat = pattern.rstrip(".")
            if not glob_pat:
                return False
            regex = _CONSECUTIVE_ESCAPED_STARS.sub(".*", re.escape(glob_pat))
            return bool(re.fullmatch(regex, host))
        elif rule.rule_type == "cidr":
            candidate = host[1:-1] if host.startswith("[") and host.endswith("]") else host
            try:
                net = ipaddress.ip_network(pattern, strict=False)
                if "/" in candidate:
                    other = ipaddress.ip_network(candidate, strict=False)
                    if other.version == net.version:
                        return other.subnet_of(net)
                    if (
                        isinstance(other, ipaddress.IPv6Network)
                        and net.version == 4
                        and other.network_address.ipv4_mapped is not None
                        and other.broadcast_address.ipv4_mapped is not None
                    ):
                        return (
                            other.network_address.ipv4_mapped in net
                            and other.broadcast_address.ipv4_mapped in net
                        )
                    return False
                addr = ipaddress.ip_address(candidate)
                if addr.version == net.version:
                    return addr in net
                if (
                    isinstance(addr, ipaddress.IPv6Address)
                    and addr.ipv4_mapped is not None
                    and net.version == 4
                ):
                    return addr.ipv4_mapped in net
                return False
            except ValueError:
                return False
        return False

    def to_dict(self):
        result = {
            "rules": [
                {
                    "pattern": rule.pattern,
                    "rule_type": rule.rule_type,
                    "description": rule.description,
                }
                for rule in self.rules
            ]
        }
        if self.deny_rules:
            result["deny_rules"] = [
                {
                    "pattern": rule.pattern,
                    "rule_type": rule.rule_type,
                    "description": rule.description,
                }
                for rule in self.deny_rules
            ]
        if self.default_action != "deny":
            result["default_action"] = self.default_action
        return result

    def blocked_cidrs(self) -> Tuple[List[str], List[str]]:
        """Return collapsed (ipv4_cidrs, ipv6_cidrs) from deny_rules."""
        v4_nets: List[ipaddress.IPv4Network] = []
        v6_nets: List[ipaddress.IPv6Network] = []
        for rule in self.deny_rules:
            if rule.rule_type != "cidr":
                continue
            net = ipaddress.ip_network(rule.pattern, strict=False)
            if isinstance(net, ipaddress.IPv4Network):
                v4_nets.append(net)
            else:
                v6_nets.append(net)
        v4 = [str(n) for n in ipaddress.collapse_addresses(v4_nets)] if v4_nets else []
        v6 = [str(n) for n in ipaddress.collapse_addresses(v6_nets)] if v6_nets else []
        return v4, v6

    def blocked_hosts(self) -> List[str]:
        """Return sorted concrete hostnames to sinkhole in /etc/hosts."""
        hosts = set()
        for rule in self.deny_rules:
            if rule.rule_type == "exact":
                h = rule.pattern.strip().lower().lstrip(".").rstrip(".")
                if h and not _has_control_or_whitespace(h) and not is_ip_or_cidr(h):
                    hosts.add(h)
            elif rule.rule_type == "domain":
                h = rule.pattern.strip().lower().lstrip(".").rstrip(".")
                if h and not _has_control_or_whitespace(h) and not is_ip_or_cidr(h):
                    hosts.add(h)
                    if not h.startswith("www.") and h.count(".") == 1:
                        hosts.add(f"www.{h}")
        return sorted(hosts)

    def to_hosts_blocklist(self) -> str:
        """Emit a managed /etc/hosts sinkhole block for deny_rules only."""
        hosts = self.blocked_hosts()
        if not hosts:
            return ""
        lines = [
            HOSTS_BLOCK_BEGIN,
            "# Generated by awwall — permanent domain sinkhole (do not edit between markers)",
        ]
        for host in hosts:
            lines.append(f"0.0.0.0 {host}")
            lines.append(f":: {host}")
        lines.append(HOSTS_BLOCK_END)
        return "\n".join(lines) + "\n"

    def to_hosts_format(self):
        lines = [
            "# Generated by awwall - egress allowlist",
            "# NOTE: This only represents the rules in awwall format.",
            "# Use 'awwall emit --format nftables' or '--format iptables' for firewall rules.",
        ]

        for rule in self.rules:
            if rule.rule_type in ("exact", "domain"):
                pat = rule.pattern.strip().lstrip(".").rstrip(".")
                if not pat or _has_control_or_whitespace(pat):
                    continue
                desc = _clean_comment(rule.description)
                comment = f" # {desc}" if desc else ""
                lines.append(f"127.0.0.1 {pat}{comment}")

        blocklist = self.to_hosts_blocklist()
        if blocklist:
            lines.append("")
            lines.append(blocklist.rstrip("\n"))

        return "\n".join(lines) + "\n"

    def to_nftables_format(self, table_name: str = "awwall_blocklist") -> str:
        """Emit an atomic, idempotent nftables ruleset enforcing deny_rules CIDRs."""
        if not _TABLE_NAME_RE.match(table_name):
            raise ValueError(f"Invalid nftables table name: {table_name!r}")
        v4, v6 = self.blocked_cidrs()
        lines = [
            "#!/usr/sbin/nft -f",
            "# Generated by awwall — permanent kernel IPv4/IPv6 firewall blocklist",
            f"table inet {table_name}",
            f"delete table inet {table_name}",
            "",
            f"table inet {table_name} {{",
        ]

        if v4:
            lines.append("    set blocked_v4 {")
            lines.append("        type ipv4_addr")
            lines.append("        flags interval")
            lines.append("        auto-merge")
            lines.append("        elements = {")
            for idx, cidr in enumerate(v4):
                comma = "," if idx + 1 < len(v4) else ""
                lines.append(f"            {cidr}{comma}")
            lines.append("        }")
            lines.append("    }")
            lines.append("")

        if v6:
            lines.append("    set blocked_v6 {")
            lines.append("        type ipv6_addr")
            lines.append("        flags interval")
            lines.append("        auto-merge")
            lines.append("        elements = {")
            for idx, cidr in enumerate(v6):
                comma = "," if idx + 1 < len(v6) else ""
                lines.append(f"            {cidr}{comma}")
            lines.append("        }")
            lines.append("    }")
            lines.append("")

        lines.append("    chain input {")
        lines.append("        type filter hook input priority filter - 15; policy accept;")
        if v4:
            lines.append("        ip saddr @blocked_v4 counter drop")
        if v6:
            lines.append("        ip6 saddr @blocked_v6 counter drop")
        lines.append("    }")
        lines.append("")

        lines.append("    chain forward {")
        lines.append("        type filter hook forward priority filter - 15; policy accept;")
        if v4:
            lines.append("        ip saddr @blocked_v4 counter drop")
            lines.append("        ip daddr @blocked_v4 counter reject with icmp type admin-prohibited")
        if v6:
            lines.append("        ip6 saddr @blocked_v6 counter drop")
            lines.append("        ip6 daddr @blocked_v6 counter reject with icmpv6 type admin-prohibited")
        lines.append("    }")
        lines.append("")

        lines.append("    chain output {")
        lines.append("        type filter hook output priority filter - 15; policy accept;")
        if v4:
            lines.append("        ip daddr @blocked_v4 counter reject with icmp type admin-prohibited")
        if v6:
            lines.append("        ip6 daddr @blocked_v6 counter reject with icmpv6 type admin-prohibited")
        lines.append("    }")
        lines.append("}")
        return "\n".join(lines) + "\n"

    def to_iptables_format(self):
        v4, v6 = self.blocked_cidrs()
        lines = [
            "#!/bin/bash",
            "# Generated by awwall - egress firewall policy",
        ]

        if self.default_action == "deny":
            lines.extend([
                "# NOTE: Domain allowlist rules require integration with DNS resolution.",
                "# Recommended: use this with conntrack + DNS interception.",
                "",
                "# Default: DROP outbound",
                "iptables -P OUTPUT DROP",
                "iptables -P FORWARD DROP",
                "ip6tables -P OUTPUT DROP",
                "ip6tables -P FORWARD DROP",
                "",
                "# Allow localhost",
                "iptables -A OUTPUT -d 127.0.0.1 -j ACCEPT",
                "ip6tables -A OUTPUT -d ::1 -j ACCEPT",
                "",
                "# Allow related/established",
                "iptables -A OUTPUT -m state --state ESTABLISHED,RELATED -j ACCEPT",
                "ip6tables -A OUTPUT -m state --state ESTABLISHED,RELATED -j ACCEPT",
                "",
            ])

        if v4 or v6:
            lines.append("# Explicit CIDR deny rules (ingress, forward, egress)")
            for cidr in v4:
                lines.append(f"iptables -I INPUT 1 -s {cidr} -j DROP")
                lines.append(f"iptables -I FORWARD 1 -s {cidr} -j DROP")
                lines.append(f"iptables -I FORWARD 1 -d {cidr} -j REJECT --reject-with icmp-admin-prohibited")
                lines.append(f"iptables -I OUTPUT 1 -d {cidr} -j REJECT --reject-with icmp-admin-prohibited")
            for cidr in v6:
                lines.append(f"ip6tables -I INPUT 1 -s {cidr} -j DROP")
                lines.append(f"ip6tables -I FORWARD 1 -s {cidr} -j DROP")
                lines.append(f"ip6tables -I FORWARD 1 -d {cidr} -j REJECT --reject-with icmp6-adm-prohibited")
                lines.append(f"ip6tables -I OUTPUT 1 -d {cidr} -j REJECT --reject-with icmp6-adm-prohibited")
            lines.append("")

        if self.rules:
            lines.append("# Rules (requires DNS A/AAAA record resolution)")
            for rule in self.rules:
                pat = _clean_comment(rule.pattern)
                desc = _clean_comment(rule.description)
                comment = f" # {desc}" if desc else ""
                if rule.rule_type == "exact":
                    lines.append(f"# EXACT: {pat}{comment}")
                    lines.append(f"# iptables -A OUTPUT -d <IP-of-{pat}> -j ACCEPT")
                elif rule.rule_type == "domain":
                    lines.append(f"# DOMAIN: {pat}{comment}")
                    lines.append(f"# iptables -A OUTPUT -d <IP-of-*.{pat}> -j ACCEPT")
                elif rule.rule_type == "glob":
                    lines.append(f"# GLOB: {pat}{comment}")
                    lines.append(f"# iptables -A OUTPUT -d <IP-matching-{pat}> -j ACCEPT")
                elif rule.rule_type == "cidr":
                    net = ipaddress.ip_network(rule.pattern.strip().strip("[]"), strict=False)
                    tool = "ip6tables" if net.version == 6 else "iptables"
                    lines.append(f"{tool} -A OUTPUT -d {net} -j ACCEPT{comment}")

        return "\n".join(lines) + "\n"


__all__ = [
    "Policy",
    "AllowRule",
    "DenyRule",
    "HOSTS_BLOCK_BEGIN",
    "HOSTS_BLOCK_END",
    "is_ip_or_cidr",
    "merge_hosts_file",
    "normalize_cidr",
]
