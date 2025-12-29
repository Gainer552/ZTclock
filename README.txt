Zero-Trust Clock

Project Overview
Zero-Trust Clock is a novel Linux security monitoring experiment focused on
time-ordering correctness, not timing attacks.

Most security mechanisms silently assume that time flows forward consistently
and that events occur in causal order. When those assumptions fail, security
logic can break without crashes, logs, or obvious exploits.

Zero-Trust Clock instruments multiple Linux time and event sources to detect:

- Impossible or inconsistent event orderings.
- Monotonic clock regressions.
- Cross-domain clock inconsistencies.
- Events that appear to occur before their cause.
- Silent time-logic failures that undermine security controls.

This tool does NOT attempt to exploit timing issues. It exists to observe
whether time-based assumptions still hold.

What It Monitors
Zero-Trust Clock continuously samples and correlates events from:

- CLOCK_REALTIME vs CLOCK_MONOTONIC behavior.
- Process lifecycle ordering (fork --> exec --> exit).
- Kernel scheduling and trace events (tracefs).
- Power and hardware events via udev.
- Cross-domain causal ordering between these sources.

It classifies observations into:
- NORM  – Expected, consistent behavior.
- ANOM  – Unusual but not clearly dangerous behavior.
- THRT  – Strong evidence of time-ordering violations.

The goal is to surface failures that would normally go unnoticed.

Why This Matters
Security mechanisms that rely on correct time ordering include:

- Authentication timeouts.
- Replay protection windows.
- Rate limiting.
- Audit logging.
- Session expiration.
- Temporal access controls.

If time ordering breaks:
- Security can silently fail.
- Logs may become misleading.
- No crashes or alerts may occur.
- Exploits may become invisible.

Zero-Trust Clock treats time itself as untrusted.

Usage
1. Ensure the script is executable: chmod +x ztclock.sh

2. Run with root privileges for best coverage: sudo ./ztclock.sh

Running as root is strongly recommended in order to:
- Access tracefs.
- Receive kernel scheduling events.
- Observe udev power and hardware signals.
- Avoid missing critical ordering data.

Without sudo, many checks will be incomplete or unavailable.

Output
- Live terminal output shows a continuously updating event stream.
- Events are color-coded:
    Blue   = Normal
    Yellow = Anomaly
    Red    = Threat
- A full textual log is written to the current directory: time_order_guard_<timestamp>.txt

The running-list display is intentional and preserves historical context
during live monitoring.

Design Philosophy
- Conservative detection: no false threat inflation.
- No dependency on containers, VMs, or time virtualization.
- Minimal external tooling.
- Fail-safe observation rather than enforcement.
- Designed to reveal silent security failures.

This project prioritizes correctness and observability over polish.

Limitations
- Not a replacement for IDS/IPS or kernel hardening.
- Detection depends on system activity and privileges.
- Some checks require induced or pathological conditions to trigger.

Absence of alerts does not imply absence of risk.

License / Legal Disclaimer
This software is provided "AS IS", without warranty of any kind, express or
implied, including but not limited to the warranties of merchantability,
fitness for a particular purpose, and noninfringement.

In no event shall the authors or contributors be liable for any claim, damages,
or other liability, whether in an action of contract, tort, or otherwise,
arising from, out of, or in connection with the software or the use or other
dealings in the software.

This tool is intended for defensive security research, diagnostics, and
educational use only. You are solely responsible for ensuring that its use
complies with all applicable laws, regulations, and organizational policies.

Running this software with elevated privileges may impact system behavior.
Use at your own risk.