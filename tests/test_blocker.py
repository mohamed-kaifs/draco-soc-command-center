"""UFW blocker tests: dry-run safety is the whole point of this module."""
from unittest import mock

from soc.blocker import UfwBlocker


def test_dry_run_records_but_never_executes():
    blocker = UfwBlocker(execute=False)
    with mock.patch("soc.blocker.subprocess.run") as run:
        action = blocker.block("203.0.113.10", reason="test")
    run.assert_not_called()
    assert action["status"] == "recorded"
    assert action["command"] == "ufw deny from 203.0.113.10"
    assert action["mode"] == "dry-run"


def test_private_and_loopback_never_blocked_even_in_execute_mode():
    blocker = UfwBlocker(execute=True)
    with mock.patch("soc.blocker.subprocess.run") as run, \
         mock.patch("soc.blocker.shutil.which", return_value="/usr/sbin/ufw"):
        for ip in ("192.168.1.5", "127.0.0.1", "10.0.0.9", "172.16.0.4"):
            assert blocker.block(ip)["status"] == "skipped"
    run.assert_not_called()


def test_execute_mode_without_ufw_binary_fails_safely():
    blocker = UfwBlocker(execute=True)
    with mock.patch("soc.blocker.shutil.which", return_value=None), \
         mock.patch("soc.blocker.subprocess.run") as run:
        action = blocker.block("203.0.113.10")
    run.assert_not_called()
    assert action["status"] == "failed"


def test_execute_mode_runs_argument_list_not_shell():
    blocker = UfwBlocker(execute=True)
    fake = mock.Mock(returncode=0, stdout="Rule added", stderr="")
    with mock.patch("soc.blocker.shutil.which", return_value="/usr/sbin/ufw"), \
         mock.patch("soc.blocker.subprocess.run", return_value=fake) as run:
        action = blocker.block("203.0.113.10")
    assert action["status"] == "executed"
    args, kwargs = run.call_args
    assert args[0] == ["ufw", "deny", "from", "203.0.113.10"]
    assert kwargs.get("shell") is not True


def test_duplicate_ip_actioned_once():
    blocker = UfwBlocker(execute=False)
    first = blocker.block("203.0.113.10")
    second = blocker.block("203.0.113.10")
    assert first["status"] == "recorded"
    assert second["status"] == "skipped"
    assert len(blocker.actions) == 1
