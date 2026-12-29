# Security

This is a reference implementation. It has not been independently reviewed.

**Counts as a vulnerability:** a tool call that the gate allows although its target came only from untrusted text; an image or embed that survives the egress guard and is fetched from a host that is not allowed; an edited audit log that still verifies; an input that stalls the scanner.

**Already known:** a reworded attack that the *detector* misses. That is expected, and documented in [04-evaluation.md](04-evaluation.md). Rule improvements are welcome as ordinary pull requests.

Please report vulnerabilities through GitHub's private reporting (Security tab, "Report a vulnerability") with the smallest example that shows the problem. Bypasses that are fixed become tests, with credit.
