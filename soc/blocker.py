"""UFW firewall blocking - SAFE BY DEFAULT.

Default behaviour is *dry-run*: the blocker only records the command it
*would* run (``ufw deny from <ip>``). Nothing is executed, no sudo, no
firewall change. This is the mode you demo and interview with.

Real execution requires BOTH:
  1. environment variable  UFW_EXECUTE=1
  2. the ``ufw`` binary actually present on the machine

Even then, private / loopback / link-local addresses are never blocked
(so you cannot lock yourself out of your own lab by accident), and the
command is run as an argument list - never through a shell.
"""

from __future__ import annotations

import ipaddress
import os
import shutil
import subprocess


class UfwBlocker:
    def __init__(self, execute: bool | None = None):
        # execute=None -> decide from the environment (the normal path).
        if execute is None:
            execute = os.environ.get("UFW_EXECUTE", "0") == "1"
        self.execute = bool(execute)
        self.actions: list[dict] = []      # every intended/performed action
        self._seen: set[str] = set()       # dedupe: one action per IP

    @property
    def mode(self) -> str:
        return "execute" if self.execute else "dry-run"

    # RFC 5737 documentation ranges (TEST-NET-1/2/3). Python's ipaddress
    # module counts these as "private", but they can never be real hosts,
    # so the demo data uses them as fake attacker IPs and they are safe
    # to "block" in dry-run demonstrations.
    _DOC_NETS = [
        ipaddress.ip_network("192.0.2.0/24"),
        ipaddress.ip_network("198.51.100.0/24"),
        ipaddress.ip_network("203.0.113.0/24"),
    ]

    @classmethod
    def _is_safe_to_block(cls, ip: str) -> bool:
        try:
            address = ipaddress.ip_address(ip)
        except ValueError:
            return False
        if any(address in net for net in cls._DOC_NETS):
            return True
        # Real traffic: only ever block globally routable addresses.
        # This excludes private, loopback, link-local and multicast.
        return address.is_global

    def block(self, ip: str, reason: str = "") -> dict:
        """Record (dry-run) or perform (execute) a block for one IP."""
        command = ["ufw", "deny", "from", ip]
        action = {
            "ip": ip,
            "command": " ".join(command),
            "reason": reason,
            "mode": self.mode,
            "status": "recorded",   # recorded | executed | skipped | failed
            "detail": "",
        }

        if ip in self._seen:
            action["status"] = "skipped"
            action["detail"] = "already actioned"
            return action
        self._seen.add(ip)

        if not self._is_safe_to_block(ip):
            action["status"] = "skipped"
            action["detail"] = "private/loopback address - never auto-blocked"
            self.actions.append(action)
            return action

        if not self.execute:
            action["detail"] = "dry-run: command recorded, not executed"
            self.actions.append(action)
            return action

        # --- real execution path (only with UFW_EXECUTE=1) ---
        if shutil.which("ufw") is None:
            action["status"] = "failed"
            action["detail"] = "ufw binary not found on this machine"
            self.actions.append(action)
            return action
        try:
            result = subprocess.run(
                command, capture_output=True, text=True, timeout=15, check=False
            )
            action["status"] = "executed" if result.returncode == 0 else "failed"
            action["detail"] = (result.stdout or result.stderr or "").strip()[:300]
        except (OSError, subprocess.TimeoutExpired) as exc:
            action["status"] = "failed"
            action["detail"] = str(exc)
        self.actions.append(action)
        return action

    def block_candidates(self, candidates) -> list[dict]:
        """Action every brute-force candidate; returns the action records."""
        return [
            self.block(
                c["ip"],
                reason=f"SSH brute force: {c['failed_count']} failures in window",
            )
            for c in candidates
        ]
