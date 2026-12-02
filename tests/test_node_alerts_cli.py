"""Local node checks, alert dedupe/recovery, sinks, Prometheus textfile, exit codes."""
import json

import pytest

import glguard as g
from conftest import FIX, NOW, WALLET, FakeNet, by_id, fixture_text, make_args, make_ctx, set_metric

H = 3600


def node_findings(tmp_path, net=None, now=NOW, ctx=None):
    ctx = ctx or make_ctx(tmp_path, net, now=now)
    g.fetch_node(ctx)
    g.resolve_identity(ctx)
    return ctx, by_id(g.check_node(ctx))


# ---- discovery + node ------------------------------------------------------------

def test_prometheus_parser_on_real_metrics():
    s = g.parse_prom(fixture_text("metrics.txt"))
    assert g.metric(s, "genlayer_node_blocks_behind") == 0
    info = next(lb for n, lb, _ in s if n == "genlayer_node_info")
    assert info["network"] == "clarke" and info["staking_address"].startswith("0x711d") and info["rpc_url"].startswith("https://")
    assert g.metric(s, "genlayer_node_gas_spent_wei_total") is None              # absent until duties happen
    assert g.metric(s, "genlayer_node_consensus_submit_total", outcome="success") == 0


def test_identity_is_discovered_from_node_info(tmp_path):
    ctx, f = node_findings(tmp_path)
    i = ctx.ident
    assert i["network"] == "clarke" and i["validator"] == WALLET
    assert i["staking"] == "0x711d111510Af2Bb35c3929b709677a1E9f8ffce2" and i["rpc_url"] == "https://rpc.testnet-chain.genlayer.com"
    assert i["address_manager"] == g.NETWORKS["clarke"]["address_manager"] and i["source"] == "node"
    assert ctx.state.data["identity"]["validator"] == WALLET                      # cached for outages
    assert all(x.level == g.OK for x in f.values()), {k: v.summary for k, v in f.items()}
    assert "snapshot_age" in f["node.health"].summary                              # the permanent 'unknown' is mentioned, not alerted


def test_stale_startup_only_llm_condition_is_called_out(tmp_path):
    _, f = node_findings(tmp_path)
    p = f["node.llm_probe"]
    assert p.level == g.OK and "startup only" in p.summary and "healthy" in p.summary and "4d 22h" in p.summary


def test_flags_override_discovery(tmp_path):
    ctx = make_ctx(tmp_path, validator="0x" + "12" * 20, rpc_url="http://other")
    g.fetch_node(ctx)
    g.resolve_identity(ctx)
    assert ctx.ident["validator"] == "0x" + "12" * 20 and ctx.ident["rpc_url"] == "http://other"


def test_node_down_is_critical_and_cached_identity_keeps_chain_checks_alive(tmp_path):
    ctx, _ = node_findings(tmp_path)
    ctx.state.save()
    net = FakeNet()
    net.on("GET", "127.0.0.1:9153/health", g.NetError("connection refused"))
    net.on("GET", "127.0.0.1:9153/metrics", g.NetError("connection refused"))
    ctx2, f = node_findings(tmp_path, net)
    assert f["node.reachable"].level == g.CRIT and "connection refused" in f["node.reachable"].summary
    assert ctx2.ident["source"] == "cache" and ctx2.ident["validator"] == WALLET


def test_no_node_and_no_cache_is_config_error(tmp_path):
    net = FakeNet()
    net.on("GET", "127.0.0.1:9153/health", g.NetError("refused"))
    net.on("GET", "127.0.0.1:9153/metrics", g.NetError("refused"))
    ctx = make_ctx(tmp_path, net)
    g.fetch_node(ctx)
    with pytest.raises(g.ConfigError, match="--validator"):
        g.resolve_identity(ctx)


def test_other_network_flag_skips_local_node_checks(tmp_path):
    ctx = make_ctx(tmp_path, network="bradbury", validator="0x" + "12" * 20)
    g.fetch_node(ctx)
    g.resolve_identity(ctx)
    f = by_id(g.check_node(ctx))
    assert f["node.scope"].level == g.UNKNOWN and ctx.ident["staking"] is None and ctx.ident["portal_network"] == "bradbury3"


def test_degraded_condition_levels(tmp_path):
    h = json.loads(fixture_text("health.json"))
    h["conditions"]["chain.rpc"]["state"] = "degraded"
    h["conditions"]["chain.rpc"]["action"] = "Switch RPC."
    net = FakeNet()
    net.on("GET", "127.0.0.1:9153/health", h)
    _, f = node_findings(tmp_path, net)
    assert f["node.health"].level == g.WARN and f["node.health"].action == "Switch RPC."
    h["conditions"]["chain.sync"]["state"] = "unavailable"
    _, f = node_findings(tmp_path, net)
    assert f["node.health"].level == g.CRIT


def test_sync_disk_and_pipeline_thresholds(tmp_path):
    m = fixture_text("metrics.txt")
    m = set_metric(m, "genlayer_node_blocks_behind", 5000)
    m = set_metric(m, "genlayer_node_disk_usage_percent", 95, directory="logs")
    m = set_metric(m, "genlayer_node_transact_stuck_nonce_count", 2)
    net = FakeNet()
    net.on("GET", "127.0.0.1:9153/metrics", m)
    _, f = node_findings(tmp_path, net)
    assert f["node.sync"].level == g.CRIT and f["node.disk"].level == g.CRIT and f["node.tx_pipeline"].level == g.WARN
    net.on("GET", "127.0.0.1:9153/metrics", set_metric(fixture_text("metrics.txt"), "genlayer_node_sync_halted", 1))
    _, f = node_findings(tmp_path, net)
    assert f["node.sync"].level == g.CRIT and "halted" in f["node.sync"].summary


def test_insufficient_funds_counter_increase_pages_and_is_held_then_clears(tmp_path):
    base = fixture_text("metrics.txt")
    net = FakeNet()
    def at(value, now):
        net.on("GET", "127.0.0.1:9153/metrics", set_metric(base, "genlayer_node_fees_operator_insufficient_funds_total", value))
        ctx = make_ctx(tmp_path, net, now=now)
        g.fetch_node(ctx); g.resolve_identity(ctx)
        f = by_id(g.check_node(ctx))
        ctx.state.save()
        return f["node.funds"].level
    assert at(3, NOW) == g.OK                  # first sight: baseline only (lifetime total, not a new event)
    assert at(4, NOW + 300) == g.CRIT          # +1 = page
    assert at(4, NOW + 600) == g.CRIT          # still inside the hold window
    assert at(4, NOW + 2 * H) == g.OK          # window over, no further increase
    assert at(0, NOW + 3 * H) == g.OK          # node restart resets the counter: no false page
    assert at(1, NOW + 3 * H + 300) == g.CRIT


def test_prime_blocked_gauge_is_critical(tmp_path):
    net = FakeNet()
    net.on("GET", "127.0.0.1:9153/metrics", set_metric(fixture_text("metrics.txt"), "genlayer_node_prime_blocked_insufficient_funds", 1))
    _, f = node_findings(tmp_path, net)
    assert f["node.funds"].level == g.CRIT and "priming" in f["node.funds"].summary


def test_reverted_submission_increase_warns(tmp_path):
    base = fixture_text("metrics.txt")
    net = FakeNet()
    ctx, _ = node_findings(tmp_path, net)
    ctx.state.save()
    net.on("GET", "127.0.0.1:9153/metrics", set_metric(base, "genlayer_node_consensus_submit_total", 2, outcome="reverted"))
    _, f = node_findings(tmp_path, net, now=NOW + 300)
    assert f["node.submit"].level == g.WARN and "gas still billed" in f["node.submit"].summary


# ---- alert planning ---------------------------------------------------------------

def F(id, level, summary="s", action="do it"):
    return g.Finding(id, level, summary, action)


def test_alert_lifecycle_new_dedupe_escalate_recover():
    st = {}
    ev, st = g.plan_alerts([F("a", g.WARN)], st, 0, 6 * H)
    assert [e["kind"] for e in ev] == ["NEW"]
    ev, st = g.plan_alerts([F("a", g.WARN)], st, 300, 6 * H)
    assert ev == []                                                         # same state: silent
    ev, st = g.plan_alerts([F("a", g.CRIT)], st, 600, 6 * H)
    assert [e["kind"] for e in ev] == ["ESCALATED"] and ev[0]["prev"] == g.WARN
    ev, st = g.plan_alerts([F("a", g.CRIT)], st, 900, 6 * H)
    assert ev == []
    ev, st = g.plan_alerts([F("a", g.OK)], st, 1200, 6 * H)
    assert [e["kind"] for e in ev] == ["RECOVERED"] and st == {}
    ev, st = g.plan_alerts([F("a", g.OK)], st, 1500, 6 * H)
    assert ev == []                                                         # OK -> OK never alerts


def test_crit_reminder_every_n_hours_but_warn_never():
    ev, st = g.plan_alerts([F("a", g.CRIT), F("w", g.WARN)], {}, 0, 6 * H)
    assert len(ev) == 2
    ev, st = g.plan_alerts([F("a", g.CRIT), F("w", g.WARN)], st, 5 * H, 6 * H)
    assert ev == []
    ev, st = g.plan_alerts([F("a", g.CRIT), F("w", g.WARN)], st, 6 * H + 1, 6 * H)
    assert [(e["kind"], e["id"]) for e in ev] == [("REMINDER", "a")]
    ev, st = g.plan_alerts([F("a", g.CRIT)], st, 7 * H, 6 * H)               # reminder resets the clock
    assert ev == []


def test_improvement_and_unknown_handling():
    _, st = g.plan_alerts([F("a", g.CRIT)], {}, 0, 6 * H)
    ev, st = g.plan_alerts([F("a", g.WARN)], st, 10, 6 * H)
    assert ev[0]["kind"] == "IMPROVED"
    ev, st2 = g.plan_alerts([F("a", g.UNKNOWN)], st, 20, 6 * H)             # an outage of the check is not a recovery
    assert ev == [] and st2 == st


def test_alert_text_format():
    ev, _ = g.plan_alerts([F("operator.gas", g.CRIT, "balance 0.004 GEN", "Fund it now: genlayer account send 0xabc 50gen --account owner")], {}, 0, 1)
    text = g.format_alert(ev, {"network": "clarke", "validator": WALLET}, "0xHub")
    assert text.splitlines()[0] == "[glguard] clarke 0xD15D…6843 (0xHub)"
    assert "CRIT operator.gas: balance 0.004 GEN" in text and "-> Fund it now" in text
    rec, _ = g.plan_alerts([F("operator.gas", g.OK, "balance 50 GEN")], {"operator.gas": {"level": g.CRIT, "since": 0, "notified": 0}}, 5, 1)
    assert "RECOVERED operator.gas (was CRIT): balance 50 GEN" in g.format_alert(rec, {"network": "clarke", "validator": WALLET})


# ---- dispatch / sinks -------------------------------------------------------------

class Sink(FakeNet):
    def default_routes(self):
        super().default_routes()
        self.sent = []
        self.on("POST", "api.telegram.org", lambda b: self.sent.append(("tg", b)) or {"ok": True})
        self.on("POST", "discord.test/hook", lambda b: self.sent.append(("discord", b)) or {})
        self.on("POST", "hook.test/x", lambda b: self.sent.append(("webhook", b)) or {})


def alert_run(tmp_path, net, now, environ, **kw):
    ctx = make_ctx(tmp_path, net, now=now, environ=environ, **kw)
    report = g.run_checks(ctx, llm=True)
    return ctx, report


ENV = {"GLGUARD_TG_TOKEN": "123:SECRETTOKEN", "GLGUARD_TG_CHAT": "42", "GLGUARD_DISCORD_WEBHOOK": "https://discord.test/hook", "GLGUARD_WEBHOOK_URL": "https://hook.test/x"}


def test_dispatch_sends_to_all_sinks_once_then_dedupes(tmp_path, capsys):
    net = Sink()
    ctx, report = alert_run(tmp_path, net, NOW, ENV)
    events, problems = g.dispatch_alerts(ctx, report)
    assert problems == [] and {k for k, _ in net.sent} == {"tg", "discord", "webhook"}
    tg = next(b for k, b in net.sent if k == "tg")
    assert tg["chat_id"] == "42" and "[glguard] clarke" in tg["text"]
    wh = next(b for k, b in net.sent if k == "webhook")
    assert wh["events"] and wh["network"] == "clarke"
    assert any(e["id"] == "llm.text_chain" for e in events)
    # second run with identical findings: nothing new
    net.sent.clear()
    ctx2, report2 = alert_run(tmp_path, net, NOW + 300, ENV)
    events2, _ = g.dispatch_alerts(ctx2, report2)
    assert events2 == [] and net.sent == []


def test_recovery_alert_after_fixing_dead_model(tmp_path):
    net = Sink()
    ctx, report = alert_run(tmp_path, net, NOW, ENV)
    g.dispatch_alerts(ctx, report)
    net.sent.clear()
    models = json.loads(fixture_text("openrouter_models.json"))
    models["data"].append({"id": "qwen/qwen3-235b-a22b"})                    # model is back
    net.on("GET", "openrouter.ai/api/v1/models", models)
    ctx2, report2 = alert_run(tmp_path, net, NOW + 300, ENV)
    events, _ = g.dispatch_alerts(ctx2, report2)
    assert [(e["kind"], e["id"]) for e in events if e["kind"] == "RECOVERED"] == [("RECOVERED", "llm.text_chain")]


def test_dry_run_prints_and_does_not_touch_dedupe_state(tmp_path, capsys):
    net = Sink()
    ctx, report = alert_run(tmp_path, net, NOW, {})
    events, problems = g.dispatch_alerts(ctx, report, dry_run=True)
    out = capsys.readouterr().out
    assert "alert dry run" in out and "WARN llm.text_chain" in out and net.sent == []
    assert ctx.state.data["alerts"] == {} and problems == []


def test_failed_sink_does_not_commit_state_so_alert_retries(tmp_path):
    net = Sink()
    net.on("POST", "api.telegram.org", g.NetError("POST api.telegram.org: URLError: bot123:SECRETTOKEN refused"))
    ctx, report = alert_run(tmp_path, net, NOW, {"GLGUARD_TG_TOKEN": "123:SECRETTOKEN", "GLGUARD_TG_CHAT": "42"})
    events, problems = g.dispatch_alerts(ctx, report)
    assert events and problems and ctx.state.data["alerts"] == {}
    assert "SECRETTOKEN" not in " ".join(problems)                              # token masked in errors


def test_no_sink_configured_is_reported(tmp_path):
    net = Sink()
    ctx, report = alert_run(tmp_path, net, NOW, {})
    _, problems = g.dispatch_alerts(ctx, report)
    assert problems and "no alert sink configured" in problems[0] and ctx.state.data["alerts"] == {}


# ---- Prometheus textfile ----------------------------------------------------------

def test_textfile_metrics_atomic_and_complete(tmp_path):
    net = FakeNet()
    ctx = make_ctx(tmp_path, net)
    report = g.run_checks(ctx)
    path = tmp_path / "out" / "glguard.prom"
    g.write_textfile(str(path), report, NOW)
    text = path.read_text()
    assert 'glguard_check_state{network="clarke",check="llm.text_chain"} 1' in text
    assert 'glguard_check_state{network="clarke",check="node.health"} 0' in text
    assert 'glguard_llm_chain_alive_models{network="clarke",chain="text"} 4' in text
    assert 'glguard_llm_chain_models{network="clarke",chain="text"} 5' in text
    assert 'glguard_stake_buffer_gen{network="clarke"} 0' in text
    assert 'glguard_operator_balance_gen{network="clarke"} 50' in text
    assert 'glguard_portal_linked{network="clarke"} 1' in text and 'glguard_validator_active{network="clarke"} 0' in text
    assert "glguard_operator_runway_hours" not in text                           # unknown runway: metric absent, not 0
    assert [p.name for p in path.parent.iterdir()] == ["glguard.prom"]            # no temp file left


# ---- CLI + exit codes --------------------------------------------------------------

def run_check(tmp_path, net=None, environ=None, **kw):
    import io
    out, err = io.StringIO(), io.StringIO()
    code = g.cmd_check(make_args(tmp_path, **kw), net=net or FakeNet(), now=NOW, out=out, err=err, environ=environ or {})
    return code, out.getvalue(), err.getvalue()


def test_exit_code_warn_on_real_fixtures(tmp_path):
    code, out, _ = run_check(tmp_path)
    assert code == 1
    assert "WARN" in out and "llm.text_chain" in out and "validator.stake_buffer" in out


def test_exit_code_ok_when_thresholds_allow(tmp_path):
    code, out, _ = run_check(tmp_path, environ={"GLGUARD_BUFFER_WARN_RATIO": "1.0"}, no_llm=True)
    assert code == 0, out


def test_exit_code_crit_when_node_down(tmp_path):
    net = FakeNet()
    net.on("GET", "127.0.0.1:9153/health", g.NetError("refused"))
    net.on("GET", "127.0.0.1:9153/metrics", g.NetError("refused"))
    code, out, _ = run_check(tmp_path, net, validator=WALLET, network="clarke", no_llm=True)
    assert code == 2 and "node.reachable" in out


def test_exit_code_3_on_tool_error(tmp_path, capsys, monkeypatch):
    net = FakeNet()
    net.on("GET", "127.0.0.1:9153/health", g.NetError("refused"))
    net.on("GET", "127.0.0.1:9153/metrics", g.NetError("refused"))
    with pytest.raises(g.ConfigError):
        run_check(tmp_path, net)
    assert g.main(["check", "--config", str(tmp_path / "missing.ini"), "--no-node", "--validator", WALLET, "--network", "clarke"]) == 3
    monkeypatch.setenv("GLGUARD_NETWORK", "nope")
    assert g.main(["check", "--no-node", "--validator", WALLET]) == 3


def test_sink_failure_makes_exit_3(tmp_path):
    net = Sink()
    net.on("POST", "api.telegram.org", g.NetError("down"))
    code, _, err = run_check(tmp_path, net, environ={"GLGUARD_TG_TOKEN": "t", "GLGUARD_TG_CHAT": "c"}, alert=True)
    assert code == 3 and "telegram failed" in err


def test_json_output_is_valid_and_has_facts(tmp_path):
    code, out, _ = run_check(tmp_path, json=True)
    d = json.loads(out)
    assert d["network"] == "clarke" and d["overall"] == "WARN"
    ids = {f["id"] for f in d["findings"]}
    assert {"node.health", "validator.status", "operator.gas", "portal.link", "llm.text_chain", "llm.credits"} <= ids
    assert d["facts"]["chain"]["status"] == "pending"


def test_status_command_output(tmp_path, capsys):
    assert g.cmd_status(make_args(tmp_path), net=FakeNet(), now=NOW, environ={}) == 0
    out = capsys.readouterr().out
    assert "status    : pending" in out and "epoch     : 0" in out and "portal    : listed, linked to '0xHub'" in out
    assert "buffer 0.0000 GEN" in out


def test_bradbury_end_to_end_with_recorded_data(tmp_path):
    """--network bradbury --validator <portal wallet> --no-node: preset + AddressManager lookup + bradbury3 portal list."""
    net = FakeNet()
    w = json.loads(fixture_text("portal_bradbury.json"))["wallets"][0]["address"]
    am = g.NETWORKS["bradbury"]["address_manager"]
    data = g.call_data_string("getAddress(string)", "Staking")
    net.rpc[f'eth_call|[{{"data": "{data}", "to": "{am}"}}, "latest"]'.lower()] = "0x" + "0" * 24 + "711d111510af2bb35c3929b709677a1e9f8ffce2"
    mine = WALLET.lower()[2:]
    for key, val in list(net.rpc.items()):     # serve the recorded wallet-specific reads for the other wallet too
        if mine in key:
            net.rpc[key.replace(mine, w[2:].lower())] = val
    ctx = make_ctx(tmp_path, net, network="bradbury", validator=w, no_node=True, no_llm=True)
    report = g.run_checks(ctx, node=False, llm=False)
    assert ctx.ident["network"] == "bradbury" and ctx.ident["portal_network"] == "bradbury3"
    assert ctx.ident["staking"].lower().startswith("0x711d")          # resolved through the AddressManager
    f = by_id(report.findings)
    assert f["validator.status"].level == g.OK
    assert ctx.facts["portal"]["status"] == "active"                  # found in the bradbury3 list
    assert "differs" in f["portal.link"].summary                      # (stand-in chain data is our wallet's operator)


def test_watch_alerts_on_change_only(tmp_path, capsys):
    net = Sink()
    sleeps = []
    code = g.cmd_watch(make_args(tmp_path), net=net, environ={}, sleep=sleeps.append, max_loops=3)
    out = capsys.readouterr().out
    assert code == 0 and sleeps == [300.0, 300.0]
    assert out.count("WARN llm.text_chain") == 1          # printed once (first loop), silent afterwards
    assert out.count("change(s)") == 3
