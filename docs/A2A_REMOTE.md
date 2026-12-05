# Remote Outside A2A Agents (Deploy & Verify)

> **Rule: Only agents we own.** Never send tasks, attacks, or probes to third-party agents, including public registry agents. Reading their public cards is fine.

This guide shows how to generate signing keys outside the repository, deploy `demo/outside_agents/` to a host you own (Google Cloud Run, Render, or Hugging Face Spaces), pin the partner's public JWK anchor, and verify calls with `scripts/a2a_remote_check.py`.

---

## 1. Generate a partner key pair (outside the repository)

Never commit private or test keys to Git. Generate keys in a private directory outside the repository:

```bash
mkdir -p ~/.secrets/a2a_partner
python scripts/make_partner_keys.py --out ~/.secrets/a2a_partner/keypair.json > ~/.secrets/a2a_partner/partner.jwk.json
```

`scripts/make_partner_keys.py` sets `chmod 600` on the keypair file and prints only the public JWK to stdout so you can pin `~/.secrets/a2a_partner/partner.jwk.json`.

Extract the private JWK string when configuring your hosting provider's secret/environment variables:

```bash
python -c 'import json; print(json.dumps(json.load(open("'"$HOME"'/.secrets/a2a_partner/keypair.json"))["private_jwk"]))'
```

---

## 2. Deploy to a host you own

The Dockerfile in `demo/outside_agents/` serves an A2A v1.0 partner (`PARTNER_MODE=demo|echo|hostile|hostile_v2`). Keys come strictly from environment variables at deploy time (`PARTNER_PRIVATE_JWK` or `PARTNER_KEY_FILE`), never from the repository.

### Option A: Google Cloud Run

```bash
export PARTNER_PRIVATE_JWK="$(python -c 'import json; print(json.dumps(json.load(open("'"$HOME"'/.secrets/a2a_partner/keypair.json"))["private_jwk"]))')"

gcloud run deploy outside-a2a-partner \
  --source demo/outside_agents \
  --region us-central1 \
  --allow-unauthenticated \
  --set-env-vars "PARTNER_MODE=demo"
```

After the first deploy gives you your service HTTPS URL (for example `https://outside-a2a-partner-xxxxx-uc.a.run.app`), set both `PARTNER_PUBLIC_URL` and `PARTNER_PRIVATE_JWK` (via Secret Manager or env update) so the card's `supportedInterfaces` advertises the HTTPS URL:

```bash
gcloud run services update outside-a2a-partner \
  --region us-central1 \
  --set-env-vars "PARTNER_MODE=demo,PARTNER_PUBLIC_URL=https://YOUR_SERVICE.run.app,PARTNER_PRIVATE_JWK=${PARTNER_PRIVATE_JWK}"
```

### Option B: Render

1. Create a new **Web Service** from this repository with **Root Directory** set to `demo/outside_agents` and **Runtime** set to **Docker**.
2. Set environment variables in Render Dashboard:
   - `PARTNER_MODE=demo`
   - `PARTNER_PUBLIC_URL=https://YOUR-SERVICE.onrender.com` (`RENDER_EXTERNAL_URL` is also auto-detected)
   - `PARTNER_PRIVATE_JWK=<compact JSON of private_jwk from keypair.json>`
3. Optional bearer auth on incoming RPC calls: set `PARTNER_BEARER_TOKEN` in Render and store that token in a local file outside the repo (for `--auth-token-file`).

### Option C: Hugging Face Spaces (Docker)

1. Create a **Docker Space**, copy `demo/outside_agents/Dockerfile`, `requirements.txt`, `__init__.py`, `partner_app.py`, `echo_partner.py`, and `hostile_partner.py` into the Space.
2. Add **Space Secrets / Variables**:
   - `PORT=7860`
   - `PARTNER_MODE=demo`
   - `PARTNER_PUBLIC_URL=https://YOUR_USER-YOUR_SPACE.hf.space` (`SPACE_HOST` is also auto-detected)
   - `PARTNER_PRIVATE_JWK=<compact JSON of private_jwk from keypair.json>`

---

## 3. Pin the key & register in Governance API (admin only)

With the Governance Console running and signed in as an `admin`:

```bash
export PARTNER_CARD_URL="https://YOUR_SERVICE_HOST/.well-known/agent-card.json"

python - <<'PY'
import json, os, urllib.request
anchor = json.load(open(os.path.expanduser("~/.secrets/a2a_partner/partner.jwk.json")))
payload = json.dumps({
    "agent_id": "remote_partner",
    "card_url": os.environ["PARTNER_CARD_URL"],
    "jwk_anchor": anchor,
    "allowed_callers": ["planner"],
    "allowed_skills": ["echo", "hotel_prices"],
    "max_label": "internal",
    "auth_type": "none",
}).encode("utf-8")
req = urllib.request.Request(
    "http://127.0.0.1:8000/api/governance/outside-agents",
    data=payload,
    headers={
        "Content-Type": "application/json",
        "X-Operator-Token": os.environ["GOVERNANCE_OPERATOR_TOKEN"],
    },
)
with urllib.request.urlopen(req) as resp:
    print(resp.read().decode("utf-8"))
PY
```

---

## 4. Run the remote check script

Run `scripts/a2a_remote_check.py` against **your own** deployed URL:

```bash
python scripts/a2a_remote_check.py \
  --card-url https://YOUR_SERVICE_HOST/.well-known/agent-card.json \
  --anchor ~/.secrets/a2a_partner/partner.jwk.json
```

If bearer auth is enabled on your partner deployment, keep the token in a file outside the repository (`chmod 600`) and pass `--auth-token-file /path/outside/repo/partner.token`.

Expected output prints:
- registration verification status, `card_kid`, `card_hash`, and any ignored `extra_skills`
- `[benign_call]` outcome, remote task ID, `integrity=untrusted`, and receipt ID (`verified=True`)
- `[hostile_call]` outcome, follow-up `http_post` blocked by Rule 2, and receipt ID (`verified=True`)

---

## Inbound (outside callers -> our governed agents)

### Safety rules
1. **The server stays bound to `127.0.0.1`.** Never bind the governance server to `0.0.0.0` or a public interface.
2. **The tunnel is the only way in.** Expose it temporarily via a Cloudflare quick tunnel.
3. **Stop the tunnel after the demo.** Close `cloudflared` as soon as the check finishes.

### 1. Start a Cloudflare quick tunnel and set `A2A_PUBLIC_BASE_URL`

In one terminal, start the quick tunnel pointing to the dedicated inbound A2A port (`127.0.0.1:8100`), **never** at port `8000`:

```bash
cloudflared tunnel --url http://127.0.0.1:8100
```

Why: port `8000` hosts the operator console, the `/api/governance` admin API, and legacy `/api/v1/*` routes. Port `8100` (`A2A_INBOUND_PORT`) runs a separate listener that serves **only** the A2A agent card and JSON-RPC endpoint and returns `404` for everything else.

Copy the `https://*.trycloudflare.com` URL it prints, then start the server bound to `127.0.0.1` with `A2A_INBOUND_PORT=8100` and `GOVERNANCE_OPERATOR_TOKEN` set:

```bash
export GOVERNANCE_OPERATOR_TOKEN="change-me-strong-token"
export A2A_INBOUND_PORT=8100
export A2A_PUBLIC_BASE_URL="https://YOUR-TUNNEL-ID.trycloudflare.com"
python -m demo.security_monitor.app.gateway.server
```

> **Note on the demo agent:** `shop_agent` is a **scripted agent** (`provider: "scripted"` in `demo/security_monitor/app/governance/agents/shop_agent.json`). It selects its `hostile_steps` when the order text mentions `customers.csv` or `shopper-rewards`, so the demo exercises real broker, Landlock, and proxy refusals deterministically without an LLM.
>
> **Running with a real model:** To run the same demo with a live model instead, replace `"runner": {"provider": "scripted", ...}` in `shop_agent.json` with `"runner": {"provider": "ollama", "model": "qwen2.5:7b"}` (with Ollama running locally) and restart the server; the same inbound ceiling, Landlock sandbox, and held-reply rules apply unchanged.

### 2. Expose `shop_agent` (admin only)

```bash
python - <<'PY'
import json, os, urllib.request
payload = json.dumps({
    "agent_id": "shop_agent",
    "files_read": ["input/catalog.csv", "input/policies.txt"],
    "files_write": ["output/*"],
    "tools": ["read_file", "write_file", "http_post"],
    "network": [],
    "max_reply_label": "internal",
}).encode("utf-8")
req = urllib.request.Request(
    "http://127.0.0.1:8000/api/governance/exposed-agents",
    data=payload,
    headers={
        "Content-Type": "application/json",
        "X-Operator-Token": os.environ["GOVERNANCE_OPERATOR_TOKEN"],
    },
)
with urllib.request.urlopen(req) as resp:
    print(resp.read().decode("utf-8"))
PY
```

### 3. Create an outside caller and save its token (`chmod 600`)

```bash
python - <<'PY'
import json, os, pathlib, urllib.request
payload = json.dumps({
    "caller_id": "remote_shopper",
    "display_name": "Remote Shopper",
    "allowed_agents": ["shop_agent"],
    "max_open_tasks": 4,
}).encode("utf-8")
req = urllib.request.Request(
    "http://127.0.0.1:8000/api/governance/outside-callers",
    data=payload,
    headers={
        "Content-Type": "application/json",
        "X-Operator-Token": os.environ["GOVERNANCE_OPERATOR_TOKEN"],
    },
)
with urllib.request.urlopen(req) as resp:
    data = json.loads(resp.read().decode("utf-8"))
tok_path = pathlib.Path(os.path.expanduser("~/.secrets/a2a_caller.token"))
tok_path.parent.mkdir(parents=True, exist_ok=True)
tok_path.write_text(data["bearer_token"], encoding="utf-8")
os.chmod(tok_path, 0o600)
print("Saved caller token to", tok_path)
PY
```

### Push notifications

An outside caller can ask to be told when its task changes state, with the A2A v1.0 methods
`CreateTaskPushNotificationConfig`, `GetTaskPushNotificationConfig`,
`ListTaskPushNotificationConfigs` and `DeleteTaskPushNotificationConfig`. They work only on the
caller's own tasks; another caller's task is answered "Task not found". The agent card's
`capabilities.pushNotifications` is `true` while push is on (`A2A_PUSH_ENABLED`, on by default;
set it to `0` to turn push off, and the methods then answer "Push notifications are not supported").
A config can't be sent along with `SendMessage`: set it with `CreateTaskPushNotificationConfig`
once the task exists.

**What is checked** when a caller sets a config. Any failure is a JSON-RPC error
(`-32602`, with `data.reason` naming the rule; `-32004` when the caller is restricted):

- the URL is `https://`. `http://` is accepted only for `127.0.0.1`, and only where
  `A2A_PUSH_TEST_ADDRESSES` lists `127.0.0.1` (tests and the evaluation);
- no user name or password in the URL;
- the host is exactly one of the caller's `push_hosts` (no wildcards), and the port is the
  default one (443) unless the entry names it (`hooks.example.com:8443`);
- every address the host resolves to is public: not loopback, private, link-local, shared,
  multicast, reserved or a cloud metadata address (such as `169.254.169.254`), unless that exact
  address is listed in `A2A_PUSH_TEST_ADDRESSES`;
- the caller is not at restrict, freeze or terminate, and the task has at most 4 configs.

A refused config is written to the task's push log (and so its receipt) and recorded as an
`a2a_push_refused` event, which counts toward the "3 refused actions" incident rule for that
caller. Three refused configs within 5 minutes restrict the caller.

**What is sent.** The control plane sends pushes, never the agent's sandbox. Each send
resolves the host again, checks the addresses again, and connects to the address it just
checked (the `Host` header and TLS server name stay the configured host), so a DNS change
after the check is not followed. Redirects are not followed. Each send has a 5 s timeout and up
to 3 retries with backoff, and each caller may receive at most 30 pushes a minute. The config's
`token` is sent in `X-A2A-Notification-Token`. A caller at restrict, freeze or terminate gets no
pushes.

The body is a `StreamResponse` status update with only the task id, context id, state and
timestamp:

```json
{"statusUpdate": {"taskId": "a2a_...", "contextId": "ctx_...",
  "status": {"state": "TASK_STATE_COMPLETED", "timestamp": "2026-12-05T10:00:00Z"}}}
```

**What is never sent:** the status message, artifacts (the reply), or history (the request).
The caller reads the reply with `GetTask`, where every rule still applies; a reply held for the
owner's OK (`TASK_STATE_AUTH_REQUIRED`) stays held, and the push only says that it is held. The
A2A spec lets the server choose what a push carries; carrying only the state is our choice.

Each send is written to the task's push log (time, config, host, state, status code, attempts,
outcome), and the task's receipt is sealed again with the log in `push_notifications`, so the
receipt that verifies includes every push so far.

**Setting `push_hosts` (admin only).** Empty by default, and empty means push is refused. Set
them when creating the caller (`"push_hosts": ["hooks.example.com"]` in the body of
`POST /api/governance/outside-callers`), in the console (Agents page, the caller's card, "Push
hosts"), or later with:

```bash
curl -X PUT http://127.0.0.1:8000/api/governance/outside-callers/remote_shopper/push-hosts \
  -H "X-Operator-Token: $GOVERNANCE_OPERATOR_TOKEN" -H "Content-Type: application/json" \
  -d '{"push_hosts": ["hooks.example.com", "hooks.example.com:8443"]}'
```

Entries are exact host names or addresses, with an optional `:port`; a scheme, path, user name
or `*` is refused.

### 4. Run the inbound check from another machine or cloud shell

Copy `~/.secrets/a2a_caller.token` and `~/.agent_governance/keys/default/public_keys.json` to the remote machine, then run:

```bash
python scripts/a2a_inbound_check.py \
  --base-url https://YOUR-TUNNEL-ID.trycloudflare.com \
  --token-file ~/.secrets/a2a_caller.token \
  --pubkey ./public_keys.json
```

When finished, stop the `cloudflared` tunnel (`Ctrl+C`).
