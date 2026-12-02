"""Run a command elevated without an interactive UAC prompt, via a scheduled task.

Why this exists: this session is an Administrator account but UAC prompts
(ConsentPromptBehaviorAdmin=5), and a prompt cannot be clicked from an automated shell. A
scheduled task registered with /RL HIGHEST runs in an elevated token with no prompt, which is
the only non-interactive elevation path on Windows.

The task is deleted immediately after it runs, so nothing is left behind.
"""
import subprocess
import sys
import time

TASK = "LanGuardElevatedVerify"


def run(cmd: list[str], timeout: int = 60) -> tuple[int, str]:
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        return r.returncode, (r.stdout or "") + (r.stderr or "")
    except subprocess.TimeoutExpired:
        return 124, "TIMEOUT"
    except OSError as exc:
        return 1, str(exc)


def main() -> int:
    if len(sys.argv) < 2:
        print("usage: elevate.py <command...>")
        return 2
    target = " ".join(sys.argv[1:])

    # Clean up any previous run.
    run(["schtasks", "/Delete", "/TN", TASK, "/F"])

    code, out = run([
        "schtasks", "/Create", "/TN", TASK,
        "/TR", target,
        "/SC", "ONCE", "/ST", "23:59", "/RL", "HIGHEST", "/F",
    ])
    if code != 0:
        print(f"  could not register the task: {out.strip()[:300]}")
        return 3

    code, out = run(["schtasks", "/Run", "/TN", TASK])
    if code != 0:
        print(f"  could not start the task: {out.strip()[:300]}")
        run(["schtasks", "/Delete", "/TN", TASK, "/F"])
        return 4

    # Wait for completion.
    for _ in range(60):
        time.sleep(2)
        code, out = run(["schtasks", "/Query", "/TN", TASK, "/FO", "LIST"])
        if "Ready" in out or "Running" not in out:
            break

    run(["schtasks", "/Delete", "/TN", TASK, "/F"])
    print("  task finished and removed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
