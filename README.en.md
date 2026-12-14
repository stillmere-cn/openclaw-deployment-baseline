# Agent Deployment Baseline

**A read-only security self-check and a hardened deployment template for always-on AI agents such as OpenClaw.**

[中文说明](README.md)

Always-on agents stay online, hold tokens, call tools and reach the network. "It runs" and "it is safe to put into production" are separated by a set of details: what the gateway listens on, where credentials live, what the container is allowed to do, where outbound traffic can go, and whether logs survive. This project turns those details into 31 checks, 20 of which a script verifies automatically against the live container, plus a deployment template that passes all of them.

## Measured result

The same official image (OpenClaw 2026.12.10), deployed the common way and with this template:

| | Automatic checks passed | Failed | Manual review |
|---|---|---|---|
| [Common deployment](reports/01_常见部署（未加固）.html) | 11 / 20 | 9 | 11 |
| [Hardened with this template](reports/02_加固后.html) | 20 / 20 | 0 | 11 |

The nine failures in the common deployment: the management port listens beyond loopback, a plaintext token sits in an environment variable, credentials are not mounted read-only, there is no tool allowlist, the root filesystem is writable, Linux capabilities are not dropped, there are no resource limits, outbound traffic is unrestricted, and logs are neither kept on a separate volume nor rotated.

The OpenClaw image refuses to start without authentication, which is a good default. The comparison instance adds a random token through an environment variable, as many quick setups do, and keeps everything else at defaults.

## What is checked

| Area | Checks | Auto | Manual | Focus |
|---|---|---|---|---|
| Network exposure | 3 | 3 | 0 | Loopback-only management port, no published host port, gateway healthy |
| Authentication | 3 | 2 | 1 | Token or password mode, no sample values, offboarding and rotation |
| Credentials | 3 | 3 | 0 | No plaintext secrets in config or environment, read-only file mount |
| Tool allowlist | 3 | 1 | 2 | Explicit allowlist, reviewed plugins, per-identity workspaces |
| High-risk approvals | 3 | 0 | 3 | Writes, outbound actions and commands need approval, bound to parameters, default deny on timeout |
| Isolation | 6 | 6 | 0 | Non-root, read-only root, not privileged, capabilities dropped, no engine socket, resource limits |
| Outbound network | 3 | 2 | 1 | Internal network only, egress through a proxy with an explicit list, list reviewed |
| Logging and audit | 3 | 2 | 1 | Logs on, separate volume with rotation, verifiable audit trail |
| Backup and restore | 2 | 0 | 2 | Encrypted backups, restore drills |
| Updates | 2 | 1 | 1 | Traceable image digest, owner and window for security updates |
| **Total** | **31** | **20** | **11** | |

Each item's check, rationale and fix are in [checklist.yaml](checklist.yaml). Manual items cannot be judged from configuration alone; they need process evidence such as rotation records, approval logs or restore reports.

## Usage

You need a Linux host with Docker Engine, Docker Compose and Python 3.10+.

1. **Check an existing deployment.** Replace `my-agent` with your agent's container name:
   ```bash
   python3 selfcheck.py before --container my-agent --out ./my-report
   ```
2. **Harden with the template.** Prepare credentials and directories as described in [hardened](hardened/), then start:
   ```bash
   python3 hardened/prepare.py
   docker compose -f hardened/compose.yaml up -d
   ```
3. **Re-check** once the gateway is healthy:
   ```bash
   python3 selfcheck.py after --out ./my-report
   ```

The script exits with 0 when every automatic check passes and 1 otherwise, so it can gate a release pipeline. Reports are written as HTML and Markdown.

## What it does not do

- It is read-only. It changes no configuration and restarts no container.
- It inspects only the named containers on the local Docker host. It connects to no other host and performs no scanning or probing.
- Reports record conclusions only, never token or password values.
- Passing every check does not mean there is no risk. Model behaviour, business permissions and human processes still need their own review.

## Approval gateway (demo)

[approval-gateway](approval-gateway/) is a standalone MCP stdio proxy that holds write actions (delete, send, change configuration, run commands) until a reviewer approves them once in a web page. Reject, timeout (300 s) and service restart all result in no execution. Every call is written to a JSONL audit trail in which each line carries an HMAC of its content and the previous line's digest, plus a separately signed tail anchor; editing any line or truncating the file is detected by `gateway.py verify`. The backend actions are simulated; wiring real tools and reviewers is deployment-specific.

## Tests

```bash
python3 test_demo.py
```

Synthetic misconfigurations are caught 20/20. Read-only calls, five kinds of pending writes, rejection, expiry, double approval and unknown tools behave as expected. Every audit line rewritten in canonical form is caught by the digest chain (21/21), and deleting the last line is caught by the tail anchor.

## Help

For hands-on checks, hardening, approval integration and handover documentation, contact **Stillmere · [stillmere.cn](https://stillmere.cn)**.

---

Scripts and templates in this repository are released under the MIT License, see [LICENSE](LICENSE). The OpenClaw image is pulled from its official registry and used under its [MIT License](https://github.com/openclaw/openclaw/blob/v2026.12.10/LICENSE).
