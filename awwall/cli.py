"""awwall CLI: check, manage, and enforce egress allowlists and kernel blocklists."""

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

from awwall import (
    HOSTS_BLOCK_BEGIN,
    HOSTS_BLOCK_END,
    AllowRule,
    DenyRule,
    Policy,
    _validate_description,
    _validate_rule_fields,
    is_ip_or_cidr,
    merge_hosts_file,
    normalize_cidr,
)

DEFAULT_POLICY_FILE = Path.home() / ".awwall" / "policy.json"
DEFAULT_NFT_FILE = Path("/etc/awwall/awwall.nft")
DEFAULT_HOSTS_FILE = Path("/etc/hosts")
DEFAULT_TABLE_NAME = "awwall_blocklist"
DEFAULT_SERVICE_NAME = "awwall-firewall.service"
_SERVICE_NAME_RE = re.compile(r"^[A-Za-z0-9_.@-]{1,128}\.service$")


def load_policy(policy_file=None):
    """Load policy from file or return empty policy."""
    if policy_file is None:
        policy_file = DEFAULT_POLICY_FILE

    if isinstance(policy_file, str):
        policy_file = Path(policy_file)

    if policy_file.exists() or policy_file.is_symlink():
        try:
            with open(policy_file, encoding="utf-8") as f:
                data = json.load(f)
            return Policy.from_dict(data)
        except Exception as e:
            print(f"ERROR: Failed to load policy: {e}", file=sys.stderr)
            return None

    return Policy()


def save_policy(policy, policy_file=None):
    """Atomically save policy to file."""
    if policy_file is None:
        policy_file = DEFAULT_POLICY_FILE

    if isinstance(policy_file, str):
        policy_file = Path(policy_file)

    _atomic_write(policy_file, json.dumps(policy.to_dict(), indent=2) + "\n", mode=0o600)


def _detect_rule_type(target: str, explicit_type=None, as_domain: bool = False) -> tuple[str, str]:
    """Return (normalized_pattern, rule_type)."""
    stripped = target.strip()
    if explicit_type:
        rule_type = explicit_type
    elif is_ip_or_cidr(stripped):
        rule_type = "cidr"
    elif "*" in stripped:
        rule_type = "glob"
    elif stripped.startswith(".") or "." not in stripped:
        rule_type = "domain" if "." not in stripped or stripped.startswith(".") else "exact"
    else:
        rule_type = "domain" if as_domain else "exact"

    return _validate_rule_fields(stripped, rule_type)


def cmd_allow(args):
    """Add an allowed host or CIDR to the policy."""
    policy = load_policy(args.policy_file)
    if policy is None:
        return 2

    try:
        pattern, rule_type = _detect_rule_type(args.host, args.type, args.as_domain)
        desc = _validate_description(args.description or "")
    except ValueError as e:
        print(f"ERROR: {e}", file=sys.stderr)
        return 2

    new_rule = AllowRule(pattern, rule_type, desc)

    for rule in policy.rules:
        if rule.pattern.lower() == pattern.lower() and rule.rule_type == rule_type:
            print(f"Rule already exists: {rule.pattern} ({rule_type})", file=sys.stderr)
            return 1

    policy.rules.append(new_rule)
    save_policy(policy, args.policy_file)
    print(f"Added allow: {pattern} ({rule_type})")
    return 0


def cmd_deny(args):
    """Add a permanently denied host, domain, glob, or IP/CIDR to the policy."""
    policy = load_policy(args.policy_file)
    if policy is None:
        return 2

    try:
        pattern, rule_type = _detect_rule_type(args.target, args.type, args.as_domain)
        desc = _validate_description(args.description or "")
    except ValueError as e:
        print(f"ERROR: {e}", file=sys.stderr)
        return 2

    new_rule = DenyRule(pattern, rule_type, desc)

    for rule in policy.deny_rules:
        if rule.pattern.lower() == pattern.lower() and rule.rule_type == rule_type:
            if getattr(args, "idempotent", False):
                print(f"Already denied: {rule.pattern} ({rule_type})")
                return 0
            print(f"Deny rule already exists: {rule.pattern} ({rule_type})", file=sys.stderr)
            return 1

    policy.deny_rules.append(new_rule)
    save_policy(policy, args.policy_file)
    print(f"Added deny: {pattern} ({rule_type})")
    return 0


def cmd_undeny(args):
    """Remove a deny rule from the policy."""
    policy = load_policy(args.policy_file)
    if policy is None:
        return 2

    target = args.target.strip()
    if is_ip_or_cidr(target):
        target = normalize_cidr(target)
    target_lower = target.lower()

    before = len(policy.deny_rules)
    policy.deny_rules = [
        r for r in policy.deny_rules
        if not (
            r.pattern.lower() == target_lower
            and (args.type is None or r.rule_type == args.type)
        )
    ]
    removed = before - len(policy.deny_rules)
    if removed == 0:
        print(f"No deny rule matched: {args.target}", file=sys.stderr)
        return 1

    save_policy(policy, args.policy_file)
    print(f"Removed {removed} deny rule(s) matching: {target}")
    return 0


def cmd_mode(args):
    """Show or update the policy default_action (deny or allow)."""
    policy = load_policy(args.policy_file)
    if policy is None:
        return 2

    if not args.action:
        print(policy.default_action)
        return 0

    policy.default_action = args.action
    save_policy(policy, args.policy_file)
    print(f"Default action set to: {policy.default_action}")
    return 0


def cmd_check(args):
    """Check if a host or IP is allowed."""
    policy = load_policy(args.policy_file)
    if policy is None:
        return 2

    allowed, rule = policy.check(args.host)

    if allowed:
        if args.verbose:
            if rule is not None:
                print(f"ALLOWED: {args.host} (matches: {rule.pattern})")
            else:
                print(f"ALLOWED: {args.host} (default_action: allow)")
        return 0
    else:
        if args.verbose:
            if isinstance(rule, DenyRule):
                print(f"DENIED: {args.host} (matches deny rule: {rule.pattern} [{rule.rule_type}])")
            else:
                print(f"DENIED: {args.host} (no rule matched)")
        return 1


def cmd_explain(args):
    """Explain why a host or IP was allowed or denied."""
    policy = load_policy(args.policy_file)
    if policy is None:
        return 2

    allowed, rule = policy.check(args.host)

    if allowed:
        print(f"ALLOWED: {args.host}")
        if rule is not None:
            print(f"  Matched allow rule: {rule.pattern} (type: {rule.rule_type})")
            if rule.description:
                print(f"  Description: {rule.description}")
        else:
            print("  Reason: No deny rule matched (default_action: allow)")
        return 0
    else:
        print(f"DENIED: {args.host}")
        if isinstance(rule, DenyRule):
            print(f"  Matched deny rule: {rule.pattern} (type: {rule.rule_type})")
            if rule.description:
                print(f"  Description: {rule.description}")
        elif policy.rules:
            print(f"  Reason: No rule matched (checked {len(policy.rules)} allow rule(s))")
        else:
            print("  Reason: Policy is empty (default deny)")
        return 1


def cmd_emit(args):
    """Emit policy in different formats."""
    policy = load_policy(args.policy_file)
    if policy is None:
        return 2

    fmt = getattr(args, "format_pos", None) or args.format
    if fmt == "hosts":
        output = policy.to_hosts_format()
    elif fmt == "hosts-blocklist":
        output = policy.to_hosts_blocklist()
    elif fmt == "iptables":
        output = policy.to_iptables_format()
    elif fmt == "nftables":
        try:
            output = policy.to_nftables_format(table_name=args.table)
        except ValueError as e:
            print(f"ERROR: {e}", file=sys.stderr)
            return 2
    elif fmt == "json":
        output = json.dumps(policy.to_dict(), indent=2) + "\n"
    else:
        print(f"Unknown format: {fmt}", file=sys.stderr)
        return 1

    if args.output:
        out_path = Path(args.output)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        with open(out_path, "w", encoding="utf-8") as f:
            f.write(output)
        print(f"Wrote {fmt} format to {args.output}")
        return 0
    else:
        print(output, end="")
        return 0


def cmd_list(args):
    """List all allow and deny rules in the policy."""
    policy = load_policy(args.policy_file)
    if policy is None:
        return 2

    print(f"Default action: {policy.default_action}")
    if not policy.rules and not policy.deny_rules:
        print("No rules defined (default: deny everything)")
        return 0

    if policy.deny_rules:
        print(f"\nDeny rules ({len(policy.deny_rules)} total):\n")
        for i, rule in enumerate(policy.deny_rules, 1):
            desc = f" - {rule.description}" if rule.description else ""
            print(f"  {i}. DENY {rule.pattern} [{rule.rule_type}]{desc}")

    if policy.rules:
        print(f"\nAllow rules ({len(policy.rules)} total):\n")
        for i, rule in enumerate(policy.rules, 1):
            desc = f" - {rule.description}" if rule.description else ""
            print(f"  {i}. ALLOW {rule.pattern} [{rule.rule_type}]{desc}")

    return 0


def _validate_service_name(name: str) -> str:
    if not isinstance(name, str) or not _SERVICE_NAME_RE.fullmatch(name) or ".." in name:
        raise ValueError(f"Invalid systemd service name: {name!r}")
    return name


def _render_systemd_unit(nft_bin: str, nft_file: Path, table_name: str) -> str:
    if any(ch in str(nft_file) or ch in str(nft_bin) for ch in ("\n", "\r")):
        raise ValueError("nft binary and file paths must not contain newlines")
    return f"""[Unit]
Description=awwall Persistent Kernel Firewall Blocklist ({table_name})
After=network-pre.target
Before=network.target

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart={nft_bin} -f {nft_file}
ExecReload={nft_bin} -f {nft_file}
ExecStop={nft_bin} delete table inet {table_name}

[Install]
WantedBy=multi-user.target
"""


def _atomic_write(path: Path, content: str, mode: int = 0o644) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=f".{path.name}.", dir=str(path.parent))
    try:
        os.chmod(tmp_name, mode)
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(content)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp_name, path)
    except Exception:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise


def cmd_apply(args):
    """Validate and apply deny rules to kernel nftables and /etc/hosts."""
    policy = load_policy(args.policy_file)
    if policy is None:
        return 2

    nft_file = Path(args.nft_file)
    hosts_file = Path(args.hosts_file)
    table_name = args.table
    v4, v6 = policy.blocked_cidrs()
    hosts = policy.blocked_hosts()

    if not args.no_nft:
        try:
            nft_script = policy.to_nftables_format(table_name=table_name)
        except ValueError as e:
            print(f"ERROR: {e}", file=sys.stderr)
            return 2

        nft_bin = shutil.which("nft") or "/usr/sbin/nft"
        if args.dry_run:
            print(f"[dry-run] Would write nftables ruleset to {nft_file} ({len(v4)} IPv4, {len(v6)} IPv6 CIDRs)")
            print(nft_script)
        else:
            if not Path(nft_bin).exists():
                print(f"ERROR: nft binary not found at {nft_bin}", file=sys.stderr)
                return 1
            _atomic_write(nft_file, nft_script, mode=0o600)
            check_proc = subprocess.run(
                [nft_bin, "-c", "-f", str(nft_file)],
                capture_output=True,
                text=True,
            )
            if check_proc.returncode != 0:
                print(f"ERROR: nft validation failed:\n{check_proc.stderr}", file=sys.stderr)
                return 1
            apply_proc = subprocess.run(
                [nft_bin, "-f", str(nft_file)],
                capture_output=True,
                text=True,
            )
            if apply_proc.returncode != 0:
                print(f"ERROR: nft apply failed:\n{apply_proc.stderr}", file=sys.stderr)
                return 1
            print(f"Applied nftables table inet {table_name} ({len(v4)} IPv4, {len(v6)} IPv6 CIDRs) from {nft_file}")

        if args.install_service:
            try:
                svc_name = _validate_service_name(args.service_name)
                unit_text = _render_systemd_unit(nft_bin, nft_file, table_name)
            except ValueError as e:
                print(f"ERROR: {e}", file=sys.stderr)
                return 2
            unit_path = Path("/etc/systemd/system") / svc_name
            if args.dry_run:
                print(f"[dry-run] Would write systemd unit {unit_path}")
                print(unit_text)
            else:
                _atomic_write(unit_path, unit_text, mode=0o644)
                subprocess.run(["systemctl", "daemon-reload"], check=True)
                subprocess.run(["systemctl", "enable", "--now", svc_name], check=True)
                print(f"Enabled and started {svc_name}")

    if not args.no_hosts:
        block_text = policy.to_hosts_blocklist()
        existing = hosts_file.read_text(encoding="utf-8") if hosts_file.exists() else ""
        merged = merge_hosts_file(existing, block_text)
        if args.dry_run:
            print(f"[dry-run] Would update {hosts_file} with {len(hosts)} sinkholed hostname(s)")
        else:
            _atomic_write(hosts_file, merged, mode=0o644)
            print(f"Updated {hosts_file} with {len(hosts)} sinkholed hostname(s)")

    return 0


def cmd_status(args):
    """Show policy summary and live kernel/hosts/systemd enforcement status."""
    policy_path = Path(args.policy_file) if args.policy_file else DEFAULT_POLICY_FILE
    policy = load_policy(policy_path)
    if policy is None:
        return 2

    v4, v6 = policy.blocked_cidrs()
    hosts = policy.blocked_hosts()
    print(f"Policy file:    {policy_path} ({'exists' if policy_path.exists() else 'missing/empty'})")
    print(f"Default action: {policy.default_action}")
    print(f"Allow rules:    {len(policy.rules)}")
    print(f"Deny rules:     {len(policy.deny_rules)} ({len(v4)} IPv4 CIDRs, {len(v6)} IPv6 CIDRs, {len(hosts)} hosts)")

    nft_bin = shutil.which("nft") or "/usr/sbin/nft"
    if Path(nft_bin).exists():
        proc = subprocess.run(
            [nft_bin, "list", "table", "inet", args.table],
            capture_output=True,
            text=True,
        )
        if proc.returncode == 0:
            print(f"nftables table: inet {args.table} ACTIVE")
            for line in proc.stdout.splitlines():
                if "counter packets" in line:
                    print(f"  {line.strip()}")
        else:
            print(f"nftables table: inet {args.table} NOT LOADED ({proc.stderr.strip()})")
    else:
        print("nftables table: nft not installed")

    hosts_file = Path(args.hosts_file)
    if hosts_file.exists():
        text = hosts_file.read_text(encoding="utf-8")
        if HOSTS_BLOCK_BEGIN in text and HOSTS_BLOCK_END in text:
            start = text.index(HOSTS_BLOCK_BEGIN)
            end = text.index(HOSTS_BLOCK_END)
            entries = [
                ln for ln in text[start:end].splitlines()
                if ln.startswith("0.0.0.0 ")
            ]
            print(f"hosts sinkhole: ACTIVE ({len(entries)} hostnames in {hosts_file})")
        else:
            print(f"hosts sinkhole: NOT PRESENT in {hosts_file}")

    if shutil.which("systemctl"):
        en = subprocess.run(
            ["systemctl", "is-enabled", args.service_name],
            capture_output=True,
            text=True,
        )
        act = subprocess.run(
            ["systemctl", "is-active", args.service_name],
            capture_output=True,
            text=True,
        )
        print(f"systemd unit:   {args.service_name} enabled={en.stdout.strip() or 'no'} active={act.stdout.strip() or 'inactive'}")

    return 0


def cmd_self_test(args):
    """Run self-tests to verify the policy engine."""
    print("Running awwall self-tests...")

    # Test 1: Default deny (empty policy)
    empty_policy = Policy()
    allowed, _ = empty_policy.check("example.com")
    assert not allowed, "FAIL: Empty policy should deny all hosts"
    print("  [PASS] Empty policy denies all")

    # Test 2: Exact match
    exact_policy = Policy([AllowRule("example.com", "exact")])
    allowed, rule = exact_policy.check("example.com")
    assert allowed and rule.pattern == "example.com", "FAIL: Exact match failed"
    print("  [PASS] Exact match works")

    # Test 3: Exact match negative (should deny similar)
    allowed, _ = exact_policy.check("api.example.com")
    assert not allowed, "FAIL: Exact match should not match subdomain"
    print("  [PASS] Exact match rejects subdomains")

    # Test 4: Domain match (includes subdomains)
    domain_policy = Policy([AllowRule("example.com", "domain")])
    allowed, _ = domain_policy.check("api.example.com")
    assert allowed, "FAIL: Domain match should include subdomains"
    print("  [PASS] Domain match includes subdomains")

    # Test 5: Domain doesn't match different domain
    allowed, _ = domain_policy.check("notexample.com")
    assert not allowed, "FAIL: Domain match should not match different domain"
    print("  [PASS] Domain match rejects different domain")

    # Test 6: Glob pattern
    glob_policy = Policy([AllowRule("*.example.com", "glob")])
    allowed, _ = glob_policy.check("api.example.com")
    assert allowed, "FAIL: Glob pattern failed"
    print("  [PASS] Glob pattern works")

    # Test 7: Glob denies non-matching
    allowed, _ = glob_policy.check("api.other.com")
    assert not allowed, "FAIL: Glob should deny non-matching"
    print("  [PASS] Glob rejects non-matching")

    # Test 8: Case insensitivity
    allowed, _ = exact_policy.check("EXAMPLE.COM")
    assert allowed, "FAIL: Policy should be case-insensitive"
    print("  [PASS] Case insensitive matching")

    # Test 9: Whitespace trimming
    allowed, _ = exact_policy.check("  example.com  ")
    assert allowed, "FAIL: Policy should trim whitespace"
    print("  [PASS] Whitespace trimming works")

    # Test 10: Malformed policy rejection
    try:
        Policy.from_dict({"rules": "not-a-list"})
        assert False, "FAIL: Should reject malformed policy"
    except ValueError:
        print("  [PASS] Rejects malformed policy")

    # Test 11: Fail-closed on missing policy file
    missing_policy = load_policy("/nonexistent/path/policy.json")
    allowed, _ = missing_policy.check("example.com")
    assert not allowed, "FAIL: Missing policy file should use empty (deny-all) policy"
    print("  [PASS] Missing policy file defaults to deny-all")

    # Test 12: Explicit deny overrides allow and CIDR matching works
    deny_policy = Policy(
        rules=[AllowRule("example.com", "domain")],
        deny_rules=[
            DenyRule("bad.example.com", "domain"),
            DenyRule("198.51.100.0/24", "cidr"),
            DenyRule("2001:db8::/32", "cidr"),
        ],
        default_action="allow",
    )
    allowed, rule = deny_policy.check("bad.example.com")
    assert not allowed and isinstance(rule, DenyRule), "FAIL: Deny rule must override allow"
    allowed, rule = deny_policy.check("198.51.100.42")
    assert not allowed and isinstance(rule, DenyRule), "FAIL: IPv4 CIDR deny failed"
    allowed, rule = deny_policy.check("2001:db8::10")
    assert not allowed and isinstance(rule, DenyRule), "FAIL: IPv6 CIDR deny failed"
    allowed, _ = deny_policy.check("good.example.com")
    assert allowed, "FAIL: Non-denied host should be allowed"
    nft = deny_policy.to_nftables_format()
    assert "198.51.100.0/24" in nft and "2001:db8::/32" in nft, "FAIL: nftables emit missing CIDRs"
    print("  [PASS] Deny precedence, IPv4/IPv6 CIDR matching, and nftables emission work")

    print("\nAll self-tests passed!")
    return 0


def main(argv=None):
    """Main CLI entry point."""
    # GENERATED doctor intercept (gen_aw_doctor.py) -- do not edit
    _dv = locals().get("argv")
    if (_dv if _dv is not None else __import__("sys").argv[1:])[:1] == ["doctor"]:
        from ._doctor import report
        return report()
    # GENERATED repo-state intercept (gen_aw_doctor.py) -- do not edit
    try:
        from awgit import state as _aw_state
    except Exception:
        _aw_state = None
    if _aw_state is not None:
        _sv = locals().get("argv")
        if _aw_state.cli_banner(_sv if _sv is not None else __import__("sys").argv[1:]):
            return 0
    from . import __version__

    parser = argparse.ArgumentParser(
        prog="awwall",
        description="Egress allowlist and kernel blocklist that fails closed: declare what a workload may reach or permanently block hosts and CIDRs.",
    )

    parser.add_argument("--version", action="version", version=f"awwall {__version__}")
    parser.add_argument("--policy-file", type=str, help=f"Policy file (default: {DEFAULT_POLICY_FILE})")
    parser.add_argument("--self-test", "--selftest", dest="self_test", action="store_true", help="Run self-tests")

    subparsers = parser.add_subparsers(dest="command", help="Command to run")

    # allow command
    allow_parser = subparsers.add_parser("allow", help="Add a host or CIDR to the allowlist")
    allow_parser.add_argument("host", help="Hostname or IP/CIDR to allow")
    allow_parser.add_argument("--type", choices=["exact", "domain", "glob", "cidr"], help="Rule type (auto-detect if not specified)")
    allow_parser.add_argument("--as-domain", action="store_true", help="Treat as domain rule (includes subdomains)")
    allow_parser.add_argument("--description", help="Rule description")
    allow_parser.set_defaults(func=cmd_allow)

    # deny / block command
    deny_parser = subparsers.add_parser("deny", aliases=["block"], help="Add a host, domain, glob, or IP/CIDR to the permanent blocklist")
    deny_parser.add_argument("target", help="Hostname, domain, glob, IP, or CIDR to block")
    deny_parser.add_argument("--type", choices=["exact", "domain", "glob", "cidr"], help="Rule type (auto-detect if not specified)")
    deny_parser.add_argument("--as-domain", action="store_true", help="Treat hostname as domain rule (includes subdomains)")
    deny_parser.add_argument("--description", help="Rule description")
    deny_parser.add_argument("--idempotent", action="store_true", help="Exit 0 if the identical deny rule already exists")
    deny_parser.set_defaults(func=cmd_deny)

    # undeny / unblock command
    undeny_parser = subparsers.add_parser("undeny", aliases=["unblock"], help="Remove a rule from the blocklist")
    undeny_parser.add_argument("target", help="Hostname, domain, glob, IP, or CIDR to unblock")
    undeny_parser.add_argument("--type", choices=["exact", "domain", "glob", "cidr"], help="Optional rule type filter")
    undeny_parser.set_defaults(func=cmd_undeny)

    # mode command
    mode_parser = subparsers.add_parser("mode", help="Show or set default_action (deny or allow)")
    mode_parser.add_argument("action", nargs="?", choices=["deny", "allow"], help="Default action when no rule matches")
    mode_parser.set_defaults(func=cmd_mode)

    # check command
    check_parser = subparsers.add_parser("check", help="Check if a host or IP is allowed")
    check_parser.add_argument("host", help="Hostname or IP to check")
    check_parser.add_argument("-v", "--verbose", action="store_true", help="Verbose output")
    check_parser.set_defaults(func=cmd_check)

    # explain command
    explain_parser = subparsers.add_parser("explain", help="Explain why a host or IP is allowed or denied")
    explain_parser.add_argument("host", help="Hostname or IP to explain")
    explain_parser.set_defaults(func=cmd_explain)

    # emit command
    emit_parser = subparsers.add_parser("emit", help="Emit policy in different formats")
    emit_parser.add_argument(
        "format_pos",
        nargs="?",
        choices=["hosts", "hosts-blocklist", "iptables", "nftables", "json"],
        help="Optional positional output format",
    )
    emit_parser.add_argument(
        "--format",
        choices=["hosts", "hosts-blocklist", "iptables", "nftables", "json"],
        default="json",
        help="Output format",
    )
    emit_parser.add_argument("--table", default=DEFAULT_TABLE_NAME, help=f"nftables table name (default: {DEFAULT_TABLE_NAME})")
    emit_parser.add_argument("--output", help="Output file (default: stdout)")
    emit_parser.set_defaults(func=cmd_emit)

    # apply command
    apply_parser = subparsers.add_parser("apply", help="Apply deny rules live to kernel nftables and /etc/hosts")
    apply_parser.add_argument("--table", default=DEFAULT_TABLE_NAME, help=f"nftables table name (default: {DEFAULT_TABLE_NAME})")
    apply_parser.add_argument("--nft-file", default=str(DEFAULT_NFT_FILE), help=f"Destination nftables file (default: {DEFAULT_NFT_FILE})")
    apply_parser.add_argument("--hosts-file", default=str(DEFAULT_HOSTS_FILE), help=f"Hosts file to update (default: {DEFAULT_HOSTS_FILE})")
    apply_parser.add_argument("--no-nft", action="store_true", help="Skip nftables enforcement")
    apply_parser.add_argument("--no-hosts", action="store_true", help="Skip /etc/hosts sinkhole update")
    apply_parser.add_argument("--install-service", action="store_true", help="Install and enable persistent systemd unit for boot reload")
    apply_parser.add_argument("--service-name", default=DEFAULT_SERVICE_NAME, help=f"Systemd unit name (default: {DEFAULT_SERVICE_NAME})")
    apply_parser.add_argument("--dry-run", action="store_true", help="Print actions without modifying system files or firewall")
    apply_parser.set_defaults(func=cmd_apply)

    # status command
    status_parser = subparsers.add_parser("status", help="Show policy summary and live enforcement state")
    status_parser.add_argument("--table", default=DEFAULT_TABLE_NAME, help=f"nftables table name (default: {DEFAULT_TABLE_NAME})")
    status_parser.add_argument("--hosts-file", default=str(DEFAULT_HOSTS_FILE), help=f"Hosts file to inspect (default: {DEFAULT_HOSTS_FILE})")
    status_parser.add_argument("--service-name", default=DEFAULT_SERVICE_NAME, help=f"Systemd unit name (default: {DEFAULT_SERVICE_NAME})")
    status_parser.set_defaults(func=cmd_status)

    # list command
    list_parser = subparsers.add_parser("list", help="List all rules in the policy")
    list_parser.set_defaults(func=cmd_list)

    args = parser.parse_args(argv)

    if args.self_test:
        return cmd_self_test(args)
    elif hasattr(args, "func"):
        return args.func(args)
    else:
        parser.print_help()
        return 0


if __name__ == "__main__":
    sys.exit(main())
