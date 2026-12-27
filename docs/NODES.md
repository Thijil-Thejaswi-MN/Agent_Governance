# Remote Node Agents (NODE-1)

A **node** is a separate Linux machine running `demo.security_monitor.node_agent` that executes governed tasks under its own Landlock, seccomp, cgroups, egress proxy, and OS sensor (`ptrace` or `ebpf`), while the **console** remains the sole governance authority.

## What Stays With the Console

- **Boundary derivation**: the console derives and resolves every `TaskBoundary` before sending a work order.
- **Approvals (OKs)**: the node forwards pending expansion/flow requests to the console and waits for a signed decision; a node can never approve an OK itself.
- **Control**: `restrict`, `freeze`, `stop`, and `terminate` come from the console.
- **Record of truth**: the console stores tasks, events, steps, outputs, and dual-signed receipts.

## Enrolment Steps

1. Start the console with `NODE_PORT` set (e.g. `NODE_PORT=8443`). By default it binds to `127.0.0.1`; set `NODE_BIND=0.0.0.0` (or a VPN/tunnel interface IP) when running a second machine.
2. In the console **Nodes** page (`/nodes`, admin only), click **Add node**, enter a display name, and copy the one-time enrolment code (valid 15 minutes, single use), the console's SHA-256 TLS fingerprint, and the org signing key's SHA-256 hash.
3. On the node machine, run:

```bash
python -m demo.security_monitor.node_agent enroll \
  --console https://<console-host>:<node-port> \
  --code <one-time-code> \
  --pin <sha256-tls-fingerprint> \
  --org-key <sha256-org-public-key>
```

This creates an Ed25519 key pair in `~/.ag_node/node_key.pem` (`0700` directory, `0600` key file; the private key never leaves the node), verifies the console's TLS certificate against `--pin` and saves that PEM to `~/.ag_node/console_cert.pem` (`0600`) for `CERT_REQUIRED` pinning on every connection (including enrolment and reconnects), checks that the returned `org_public_keys` include `--org-key`, and pins the node id and org public keys in `~/.ag_node/config.json`.

4. Start the node agent:

```bash
GOVERNANCE_SENSOR=ptrace python -m demo.security_monitor.node_agent run
```

## Message Authentication (Why Not TLS Alone)

Connections may traverse a TLS-terminating reverse proxy or tunnel, so every `/node/v1/*` message is authenticated at the application layer in addition to pinned TLS:

- **Node -> Console**: every request carries `X-AG-Node-Id`, `X-AG-Timestamp`, `X-AG-Nonce`, and `X-AG-Signature` (Ed25519 signature over `SHA-256(method + "\n" + path + "\n" + timestamp + "\n" + nonce + "\n" + sha256(body))`). The console rejects timestamps > 60 s off, replayed nonces (tracked for 5 minutes), revoked nodes, and bad signatures with `401`.
- **Console -> Node**: every response and queued command (work order, freeze, stop, expansion decision) is wrapped in an envelope signed with the console's org Ed25519 key (`signing.py`), verified by the node against its pinned `org_public_keys`.
- **Dual-signed receipts**: the node signs the finished receipt (`node_signature`) with its Ed25519 key; the console verifies `node_signature` and uploaded events/steps, then seals `signature` with its org key. `scripts/verify_receipt.py` verifies both signatures.

## Connection Loss (Fail Closed)

- **Node loses console**: if no poll or heartbeat succeeds for `10 s` (configurable via `--disconnect-timeout`), the node freezes every running task (`node_lost_console`, fail-closed) and refuses new work orders until reconnected.
- **Console loses node**: if no heartbeat arrives for `10 s` (`NODE_HEARTBEAT_TIMEOUT_S`), the console marks the node `unreachable`, marks its running tasks failed (`node_unreachable`), and opens a critical fail-closed incident (`level="freeze"`, non-resumable).

## Running on a Second Machine

- **Packages**: Python >= 3.12 with `demo/security_monitor/requirements.txt` and compiled OS helpers (`make -C demo/security_monitor/app/governance/os_layer`).
- **Root steps (if using eBPF)**: build `os_layer/ebpf/ebpf_sensor` and grant capabilities:
  ```bash
  sudo setcap cap_bpf,cap_perfmon+ep demo/security_monitor/app/governance/os_layer/ebpf/ebpf_sensor
  ```
- **Console bind**: set `NODE_BIND=0.0.0.0` (or the reachable tunnel IP) alongside `NODE_PORT=<port>`.

## Threat Model Exclusions

- The node machine's own `root` user and host kernel are trusted computing base for tasks running on that node (a local root compromise on the node can inspect or alter processes on that node, though it cannot forge the console's org signature or approve OKs).
