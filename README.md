# genlayer-validator-guard

`glguard.py` is a single-file, standard-library-only (Python 3.10+) guard for GenLayer validators.
Run it by hand or from a systemd timer. It answers the questions a Grafana board and the node's own
`/health` do not:

* **Is a model in my LLM chain dead, or my provider key empty?** When the chain is exhausted the node
  votes *Timeout*, which is penalized.
* **How long until my operator wallet runs dry?** It computes a burn rate, ignores top-ups and prints the
  funding command.
* **How close am I to the minimum stake?** One idleness slash is 1%. A validator sitting exactly on the
  minimum is deactivated by a single slash.
* **Does the portal know my validator and link it to my account?**

MIT licensed, by 0xHub.

## What it catches that the node, the portal and generic dashboards do not

| Gap | How glguard closes it |
|---|---|
| The node's `genvm.llm` health condition is probed **once, at startup**. On our node it still says `healthy`, last checked 5 days ago, while `qwen/qwen3-235b-a22b` (priority 2 of the default text chain) is gone from OpenRouter. | Reproduces the *effective* chain from the node's own config and env, compares every entry with the provider's public model list (free), and optionally sends a 1-token completion (`--probe`). It also prints that the node's own condition is stale (`node.llm_probe`). |
| Nothing warns that the only provider is a single point of failure (a node set up with one key has no fallback). | `llm.redundancy`: warns when the text chain draws on fewer than two providers, and names the keys that would add one. |
| OpenRouter credits running out is silent until every call fails. | `llm.credits`: remaining balance from `GET /api/v1/key`, days left at recent spend. |
| `fees_operator_insufficient_funds_total` is a counter nobody watches; the 0.01 GEN critical threshold is the last warning. | Counter *increase* pages (and stays flagged for an hour so a 5-minute timer cannot miss it). A runway forecast warns at < 72 h and goes critical at < 24 h, before the balance gets near the threshold. |
| Stake only matters relative to the minimum; slashes eat the margin. | `validator.stake_buffer`: warns when stake < minimum x 1.01. |
| The portal lists wallets but does not tell you that yours is unlinked or points at a different operator. | `portal.link` compares the portal's operator with the on-chain `operator()`. |
| Alerts every scrape are noise. | State-change alerts only: NEW, ESCALATED, IMPROVED, RECOVERED, and a reminder for unresolved CRITs every N hours. |

## Quick start

```bash
# on the node host (needs read access to the node's .env and the GenVM config)
python3 glguard.py check  --node-dir /opt/genlayer/node
python3 glguard.py llm    --node-dir /opt/genlayer/node            # effective chains, free
python3 glguard.py llm    --node-dir /opt/genlayer/node --probe    # + 1-token completion per model (fractions of a cent)
python3 glguard.py status --node-dir /opt/genlayer/node
python3 glguard.py watch  --node-dir /opt/genlayer/node --interval 300
```

`--node-dir` is optional when the node runs on the same host: glguard finds the running `genlayernode`
process and uses its install dir (and the GenVM version the node reports).

The network, validator wallet, Staking contract and RPC URL are discovered from the node's
`genlayer_node_info` metric. Everything can be overridden by flag, `GLGUARD_<NAME>` environment variable
or config file. Without a local node (`--no-node`), name the network and the wallet:

```bash
python3 glguard.py status --network bradbury --validator 0x... --no-node
```

For timer use, see `systemd/` (examples only; nothing is installed for you):

```bash
glguard check --alert --textfile /var/lib/node_exporter/textfile/glguard.prom
```

Exit codes: `0` ok, `1` at least one WARN, `2` at least one CRIT, `3` tool error (bad config, no alert
sink, a sink that failed). UNKNOWN findings (RPC or portal unreachable) never change the exit code and never
alert, and they do not count as a recovery either.

## Commands

| Command | What it does |
|---|---|
| `check [--json] [--probe] [--no-llm] [--no-portal] [--alert] [--alert-dry-run] [--textfile PATH] [-v]` | All checks once. |
| `llm [--probe] [--json]` | Effective text and image chains: provider, model, priority, key present, model listed, probe result, first working model, plus the warnings above. |
| `status [--json]` | Short summary: status, epoch and time to the next boundary, stake and buffer, operator balance and runway, portal link. |
| `watch --interval 300` | Loop; prints and sends only changes. |

Checks: `node.reachable node.health node.llm_probe node.sync node.funds node.submit node.tx_pipeline node.disk`
`validator.status validator.stake_buffer operator.gas portal.link llm.text_chain llm.image_chain llm.redundancy llm.credits`.

## Sample output (real run against our node, Clarke, 2 Dec 2026)

`glguard check` (exit code 1):

```
glguard 0.1.0  clarke  0xD15DDF75A32A13c6D6A9bA1FD7b93b37a4F76843

OK      node.reachable         ops server answers (node v0.6.1, GenVM v0.6.0-rc17)
OK      node.health            15 conditions, none degraded; 1 unknown (node.snapshot_age)
OK      node.llm_probe         node's own genvm.llm condition says 'healthy' but was last checked 4d 22h ago (startup only); llm.* checks below are live
OK      node.sync              in sync (0 blocks behind)
OK      node.funds             no insufficient-funds events
OK      node.submit            no failed/reverted submissions (0 succeeded since start)
OK      node.tx_pipeline       no stuck nonces or gas-limit hits
OK      node.disk              disk 20% used
OK      validator.status       pending activation (epoch 0, next epoch boundary in ~8d 2h at the earliest); validators activate 2 epochs after the deposit
WARN    validator.stake_buffer stake 42,000.0000 GEN leaves 0.0000 GEN above the minimum 42,000.0000 GEN; one idleness slash (1%) drops you below it
                                -> Top up the stake by a few percent so a single slash does not deactivate the validator.
OK      operator.gas           operator 0xc577…c729 balance 50.0000 GEN, runway n/a yet (collecting samples)
OK      portal.link            listed and linked to '0xHub', portal status inactive
WARN    llm.text_chain         1 of 5 text models dead: openrouter/qwen/qwen3-235b-a22b [not on the provider's model list]
                                -> Replace it in genvm-module-llm.yaml (check the provider's model list for the successor) and restart the LLM module.
OK      llm.image_chain        3 of 3 image models alive (listed by the provider); first working: openrouter/openai/gpt-5.4-mini
WARN    llm.redundancy         all text models come from one provider (openrouter): one outage or empty balance exhausts the chain
                                -> Add a second provider key (e.g. UNHARDCODED_API_KEY, HEURISTKEY, IOINTELLIGENCEKEY) to the node's .env and restart the node.
OK      llm.credits            openrouter balance $48.42, ~215 days at recent spend, spent $0.00 today / $1.58 this week
```

`glguard llm`:

```
TEXT chain (tried in this order; lower priority number first)
   p0   unhardcoded/route:genvm-validator                          SKIPPED  no key (UNHARDCODED_API_KEY is not set)
   p1   openrouter/deepseek/deepseek-v3.2                          alive      key ok, listed
   p2   openrouter/qwen/qwen3-235b-a22b                            DEAD       key ok, NOT LISTED
   p3   openrouter/anthropic/claude-haiku-4.5                      alive      key ok, listed
   p4   openrouter/moonshotai/kimi-k2-0905                         alive      key ok, listed
   p5   openrouter/z-ai/glm-5                                      alive      key ok, listed
   p6   heurist/meta-llama/llama-3.3-70b-instruct                  SKIPPED  no key (HEURISTKEY is not set)
   p7   ionet/meta-llama/Llama-3.3-70B-Instruct                    SKIPPED  no key (IOINTELLIGENCEKEY is not set)
   first working: openrouter/deepseek/deepseek-v3.2
```

`glguard status`:

```
GenLayer validator 0xD15DDF75A32A13c6D6A9bA1FD7b93b37a4F76843  [clarke]
  status    : pending
  activation: validators activate 2 epochs after the deposit; check again after epoch boundaries
  epoch     : 0  (next epoch boundary in ~8d 2h at the earliest)
  stake     : 42,000.0000 GEN  (minimum 42,000.0000 GEN, buffer 0.0000 GEN; pending deposit 0.0000 GEN)
  operator  : 0xc577ed50989b986f65e2fc67a08dae5c068bc729  balance 50.0000 GEN
  gas       : OK - runway n/a, burn n/a (collecting samples)
  owner     : 0xde6f4e2ead92be954d5619e1c65b38d5f4e4b1cc
  portal    : listed, linked to '0xHub', status inactive
  node      : v0.6.1 / GenVM v0.6.0-rc17, in sync (0 blocks behind)
```

Another network on the same chain, no local node (`--network bradbury --validator <wallet from the portal list> --no-node`):

```
GenLayer validator 0x2d4c7f90c9b1aa3a6a0d2c36ea8f2f65afc0ddc7  [bradbury]
  status    : active (in selectable set)
  epoch     : 8  (next epoch boundary in ~47m at the earliest)
  stake     : 43,000.0000 GEN  (minimum 42,000.0000 GEN, buffer 1,000.0000 GEN; pending deposit 0.0000 GEN)
  operator  : 0x9b4772a4767738e89fe7dd6749b1d0dc0f42128d  balance 29.6094 GEN
  portal    : listed, linked to 'Coinage x DAIC', status active
```

A real `--probe` run on the same node: 6 of 7 probes returned `ok`; the dead entry above was not probed
(already known dead, so no money is spent on it). `moonshotai/kimi-k2-0905` answered HTTP 429 *Provider returned
error* once, an upstream rate limit. The final version classifies 429/5xx/network errors as *inconclusive*
(`unverified`, retried once), never as dead; 404, 401/402/403 and other 4xx count as dead.

## Alerts as text

Telegram / Discord / webhook receive the same plain text. `--alert-dry-run` prints it instead (and leaves the
dedupe state alone):

```
[glguard] clarke 0xD15D…6843 (0xHub)
WARN operator.gas: operator 0xc577…c729 balance 6.1000 GEN, runway 61.0 h at 0.10000 GEN/h
  -> Plan a top-up: genlayer account send 0xc577ed50989b986f65e2fc67a08dae5c068bc729 50gen --account owner

[glguard] clarke 0xD15D…6843 (0xHub)
ESCALATED WARN->CRIT operator.gas: operator 0xc577…c729 balance 2.0000 GEN, runway 20.0 h at 0.10000 GEN/h
  -> Fund it now: genlayer account send 0xc577ed50989b986f65e2fc67a08dae5c068bc729 50gen --account owner

[glguard] clarke 0xD15D…6843 (0xHub)
STILL CRIT (7h 00m) operator.gas: operator 0xc577…c729 balance 1.0000 GEN, runway 10.0 h

[glguard] clarke 0xD15D…6843 (0xHub)
RECOVERED operator.gas (was CRIT): operator 0xc577…c729 balance 51.0000 GEN, runway 510.0 h
```

glguard never executes the funding command; it only prints it.

The generic webhook receives `{"network", "validator", "events": [...], "text": "..."}`.
An alert is committed to the dedupe state only when at least one sink accepted it, so a failing sink is retried
on the next run. Tokens are masked in error messages.

## How the LLM chain is reproduced

1. Read `genvm-module-llm.yaml` (found under `--node-dir`, or `--llm-config`). PyYAML is used when importable,
   otherwise a built-in YAML-subset parser (tested against the real shipped file).
2. Every model with `meta.greybox.<text|image>` enters that chain; lower number first (as
   `genvm-llm-greybox.lua` `buildChainsFromMeta` does).
3. A backend with `enabled: false` or a `${ENV[NAME]}` key that is unset or empty is dropped, as the node does at
   start. Entries are listed as `SKIPPED` with the reason. Keys come from `--env-file` (repeatable, default
   `<node-dir>/.env`; parsed, never `source`d) and then the process environment. If the node unit has several
   `EnvironmentFile=` lines, pass each file.
4. Each remaining model is checked against `GET {host}/v1/models` (OpenRouter and other OpenAI-compatible hosts
   that implement it; otherwise `unverified`). OpenRouter keys get `GET /v1/key` for the balance.
5. `--probe` posts a 1-token (`max_tokens: 16`) chat completion per remaining model.

**Verified** on our node:
* The reproduced chains equal the lines the node logged at startup (`greybox: resolved text chain from meta`
  and the image chain), with only `OPENROUTERKEY` set. A test pins this.
* Backends without a key are dropped by the node: its startup log has `could not detect key for backend` for
  comput3, heurist, ionet, libertai, morpheus and unhardcoded, then `backends left after filter: ["openrouter"]`.
* `qwen/qwen3-235b-a22b` is absent from OpenRouter's model list today; its successor
  `qwen/qwen3-235b-a22b-2507` is listed.
* Field names of `GET /api/v1/key` (`limit`, `limit_remaining`, `usage`, `usage_daily`, `usage_weekly`).
* The portal response shape. Its network id for Bradbury Phase 3 is **`bradbury3`**; `bradbury-phase3` and
  `bradbury` return an empty list.
* `linked` means `operator_user` is set: the live lists contain wallets where it is `null` (5 of 40 on Clarke).
* ABI decoding of all Staking reads against the live chain; the keccak-256 implementation against reference
  values from `@noble/hashes`; the AddressManager lookup for Bradbury (no Staking address is hard-coded for it).

**Assumed, not verified:**
* The Lua also falls back from the text chain to the image chain for *any* prompt (read from the script, never
  run). glguard reports the two chains separately and does not add the image models to the text count.
* `enabled: false` on a single model drops it from the chain (shown in the shipped docs; not exercised).
* For non-OpenRouter providers, `GET {host}/v1/models` may not exist; the result is then `unverified`, not dead.
* "Next epoch boundary" is the earliest possible end (epoch start + minimum duration). The actual boundary
  depends on the next transaction after it. Activation is described generically ("2 epochs after deposit"),
  not predicted to the hour.
* Python 3.10 compatibility is by construction (no 3.11-only syntax; `tomllib` is optional); the tests were
  run on 3.12 only.

## Config reference

Precedence: flag > `GLGUARD_<NAME>` environment variable > config file (`--config`, or `GLGUARD_CONFIG`) > default.
The file is TOML (`.toml`, Python 3.11+, optional `[glguard]` table) or INI with a `[glguard]` section.
See `glguard.example.ini`. A file that holds a token or webhook should be `chmod 600`.

| Name (flag / env / key) | Default | Meaning |
|---|---|---|
| `node_dir` | none | Node install dir; finds `.env` and the GenVM LLM config |
| `ops_url` | `http://127.0.0.1:9153` | Node ops server (`/health`, `/metrics`) |
| `network` | from node | `clarke` or `bradbury` preset |
| `validator`, `operator`, `staking`, `address_manager`, `rpc_url` | from node / preset | Override discovery |
| `llm_config` | found under `node_dir` | Path to `genvm-module-llm.yaml` |
| `state_file` | `~/.local/state/glguard/state.json` | Balance samples, counter baselines, alert dedupe, cached identity (mode 0600, atomic) |
| `tg_token`, `tg_chat` | none | Telegram sink |
| `discord_webhook` | none | Discord sink |
| `webhook_url` | none | Generic JSON webhook |
| `runway_warn_h`, `runway_crit_h` | 72, 24 | Operator runway thresholds (hours) |
| `crit_balance_gen` | 0.01 | Absolute operator balance floor (GEN) |
| `buffer_warn_ratio` | 1.01 | Warn when stake < minimum x this |
| `credits_warn_usd`, `credits_warn_days` | 2, 3 | OpenRouter credit thresholds |
| `blocks_behind_warn`, `blocks_behind_crit` | 100, 1000 | Sync lag |
| `disk_warn`, `disk_crit` | 80, 90 | Disk usage percent |
| `counter_hold_min` | 60 | How long a counter increase stays flagged |
| `renotify_hours` | 6 | Re-alert unresolved CRIT every N hours |
| `rpc_gap_s`, `http_timeout` | 0.16, 15 | RPC spacing and HTTP timeout |

Flags (`--node-dir --env-file --network --ops-url --rpc-url --validator --operator --staking --llm-config
--state-file --config`) are shared by every command; thresholds and sinks are set by env or file.

Burn rate: the state file keeps (time, operator balance) samples for 7 days. The rate is the sum of balance
*decreases* over the last 24 hours divided by the elapsed time, so top-ups are ignored. If the node exports
`genlayer_node_gas_spent_wei_total` that counter is used instead (it is absent until the validator performs
duties). At least 30 minutes of history is needed; before that the runway reads "n/a yet (collecting samples)".

Prometheus textfile metrics (`--textfile`, atomic write): `glguard_check_state{check=...}` (0 ok, 1 warn,
2 crit, -1 unknown), `glguard_operator_balance_gen`, `glguard_operator_burn_gen_per_hour`,
`glguard_operator_runway_hours`, `glguard_stake_gen`, `glguard_stake_buffer_gen`, `glguard_epoch`,
`glguard_next_epoch_eta_seconds`, `glguard_validator_active`, `glguard_llm_chain_models{chain}`,
`glguard_llm_chain_alive_models{chain}`, `glguard_llm_credits_usd`, `glguard_portal_linked`,
`glguard_last_run_timestamp_seconds`. Metrics whose value is unknown are omitted rather than reported as 0.

## RPC etiquette

The public RPC answers HTTP 429 / `-32017` above roughly 8 requests per second and for JSON-RPC batches of more
than 7. glguard sends single requests, one at a time, 0.16 s apart, and retries 429 with backoff. A full
`check` makes about 12 RPC calls.

## Tests

```bash
pip install pytest pyyaml      # pyyaml only for the parity test; glguard itself needs neither
python3 -m pytest              # 100 tests, no network
```

Fixtures in `tests/fixtures/` are recorded from the live node, RPC, OpenRouter and portal (the OpenRouter key
response is rebuilt from the verified field names with the secret label removed; portal lists are trimmed). They cover chain
resolution (dead model, missing key, disabled backend), the stake status rules, burn rate with a top-up, alert
dedupe and recovery, exit codes, sinks, the textfile, and the YAML fallback parser against the real shipped
file.

## Limitations

* It reads; it never sends a transaction, restarts a node or edits a config.
* One validator wallet per run. Run it once per node.
* The portal and the RPC are third-party services. When they are unreachable the checks report `UNKNOWN`
  instead of failing.
* `--probe` spends real money (a fraction of a cent per model) and is not part of the example timer.
  Run it from a daily timer if you want end-to-end proof of the whole chain.
* The ban/slash history is not tracked; it reports the state the Staking contract returns now.
