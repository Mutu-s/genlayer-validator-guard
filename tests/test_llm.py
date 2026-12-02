"""Effective LLM chain resolution + dead-model / key / credit detection."""
import json

import glguard as g
from conftest import FIX, FakeNet, by_id, fixture_json, fixture_text, make_ctx

# What the node itself logged at startup ("greybox: resolved text chain from meta", 27 Nov 2026,
# with only OPENROUTERKEY set):
LOGGED_TEXT = ("openrouter/deepseek/deepseek-v3.2 -> openrouter/qwen/qwen3-235b-a22b -> openrouter/anthropic/claude-haiku-4.5 "
               "-> openrouter/moonshotai/kimi-k2-0905 -> openrouter/z-ai/glm-5")
LOGGED_IMAGE = "openrouter/openai/gpt-5.4-mini -> openrouter/google/gemini-3-flash-preview -> openrouter/anthropic/claude-haiku-4.5"


def effective(chain):
    return " -> ".join(f"{e['backend']}/{e['model']}" for e in chain if not e["skipped"])


def doc():
    return g.mini_yaml(fixture_text("genvm-module-llm.yaml"))


def test_chain_reproduces_what_the_node_logged():
    res = g.resolve_chains(doc(), {"OPENROUTERKEY": "k"})
    assert effective(res["chains"]["text"]) == LOGGED_TEXT
    assert effective(res["chains"]["image"]) == LOGGED_IMAGE


def test_backends_without_key_are_skipped_but_listed():
    res = g.resolve_chains(doc(), {"OPENROUTERKEY": "k"})
    skipped = {(e["backend"], e["skipped"]) for e in res["chains"]["text"] if e["skipped"]}
    assert ("unhardcoded", "no key (UNHARDCODED_API_KEY is not set)") in skipped
    assert {b for b, _ in skipped} == {"unhardcoded", "heurist", "ionet"}


def test_extra_keys_join_the_chain_in_priority_order():
    res = g.resolve_chains(doc(), {"OPENROUTERKEY": "k", "UNHARDCODED_API_KEY": "u", "HEURISTKEY": "h"})
    names = effective(res["chains"]["text"]).split(" -> ")
    assert names[0] == "unhardcoded/route:genvm-validator"          # priority 0
    assert names[-1] == "heurist/meta-llama/llama-3.3-70b-instruct"  # priority 6


def test_empty_key_counts_as_missing_and_disabled_backend_is_skipped():
    d = doc()
    d["backends"]["openrouter"]["enabled"] = False
    res = g.resolve_chains(d, {"OPENROUTERKEY": "k"})
    assert effective(res["chains"]["text"]) == ""
    assert all(e["skipped"] == "backend enabled: false" for e in res["chains"]["text"] if e["backend"] == "openrouter")
    res = g.resolve_chains(doc(), {"OPENROUTERKEY": ""})
    assert effective(res["chains"]["text"]) == ""


def test_model_without_greybox_meta_is_ignored_and_ties_are_flagged():
    d = doc()
    d["backends"]["openrouter"]["models"]["z-ai/glm-5"]["meta"]["greybox"]["text"] = 4  # tie with kimi
    res = g.resolve_chains(d, {"OPENROUTERKEY": "k"})
    assert any("equal priorities" in n for n in res["notes"])
    assert "libertai" not in effective(res["chains"]["text"])  # models without meta.greybox never enter


def test_literal_key_in_file_counts_as_present():
    d = {"backends": {"x": {"enabled": True, "host": "h", "key": "literal", "models": {"m": {"meta": {"greybox": {"text": 1}}}}}}}
    assert effective(g.resolve_chains(d, {})["chains"]["text"]) == "x/m"


# ---- findings against the recorded OpenRouter responses -----------------------

def test_dead_model_is_found_without_spending_money(tmp_path):
    net = FakeNet()
    ctx = make_ctx(tmp_path, net)
    f = by_id(g.check_llm(ctx))
    assert f["llm.text_chain"].level == g.WARN
    assert "qwen/qwen3-235b-a22b" in f["llm.text_chain"].summary and "1 of 5" in f["llm.text_chain"].summary
    assert f["llm.image_chain"].level == g.OK
    assert not any(c[0] == "POST" for c in net.calls)  # no probe unless asked
    assert ctx.facts["llm_counts"]["text"] == {"total": 5, "alive": 4}


def test_single_provider_warns_and_names_the_fix(tmp_path):
    f = by_id(g.check_llm(make_ctx(tmp_path)))
    assert f["llm.redundancy"].level == g.WARN
    assert "UNHARDCODED_API_KEY" in f["llm.redundancy"].action


def test_all_text_models_dead_is_critical(tmp_path):
    net = FakeNet()
    net.on("GET", "openrouter.ai/api/v1/models", {"data": [{"id": "something/else"}]})
    f = by_id(g.check_llm(make_ctx(tmp_path, net)))
    assert f["llm.text_chain"].level == g.CRIT and "Timeout" in f["llm.text_chain"].action


def test_missing_key_for_only_backend_is_critical(tmp_path):
    empty = tmp_path / "empty.env"
    empty.write_text("OTHER=1\n")
    f = by_id(g.check_llm(make_ctx(tmp_path, env_file=[str(empty)])))
    assert f["llm.text_chain"].level == g.CRIT and "skipped" in f["llm.text_chain"].summary


def test_probe_marks_failing_model_dead_even_if_listed(tmp_path):
    net = FakeNet()
    net.on("POST", "/v1/chat/completions", lambda body: (404, {"error": {"message": "No endpoints found"}})
           if body["model"] == "z-ai/glm-5" else (200, {"choices": [{"message": {"content": "pong"}}]}))
    ctx = make_ctx(tmp_path, net)
    res = g.inspect_llm(ctx, probe=True)
    glm = next(e for e in res["chains"]["text"] if e["model"] == "z-ai/glm-5")
    assert glm["alive"] is False and "model not found" in glm["probe"]
    dead_listing = next(e for e in res["chains"]["text"] if e["model"] == "qwen/qwen3-235b-a22b")
    assert dead_listing["probe"] is None  # not probed: already known dead, no money spent
    ok = next(e for e in res["chains"]["text"] if e["model"] == "deepseek/deepseek-v3.2")
    assert ok["probe"] == "ok"
    assert res["first_working"]["text"] == "openrouter/deepseek/deepseek-v3.2"


def test_transient_probe_error_is_inconclusive_not_dead(tmp_path):
    net = FakeNet()
    calls = []
    net.on("POST", "/v1/chat/completions", lambda b: calls.append(b["model"]) or (429, {"error": {"message": "Provider returned error"}})
           if b["model"] == "moonshotai/kimi-k2-0905" else (200, {"choices": []}))
    ctx = make_ctx(tmp_path, net)
    res = g.inspect_llm(ctx, probe=True)
    kimi = next(e for e in res["chains"]["text"] if e["model"] == "moonshotai/kimi-k2-0905")
    assert kimi["alive"] is None and kimi["probe"].startswith("transient: HTTP 429") and calls.count("moonshotai/kimi-k2-0905") == 2  # retried once
    f = by_id(g.llm_findings(ctx, res, True))
    assert f["llm.text_chain"].level == g.WARN and f["llm.text_chain"].summary.startswith("1 of 5")  # only qwen (not listed) is dead
    assert "kimi" not in f["llm.text_chain"].summary


def test_unlistable_provider_is_unverified_not_dead(tmp_path):
    net = FakeNet()
    net.on("GET", "openrouter.ai/api/v1/models", g.NetError("down"))
    res = g.inspect_llm(make_ctx(tmp_path, net), probe=False)
    assert all(e["alive"] is None for e in res["chains"]["text"] if not e["skipped"])
    assert res["first_working"]["text"] == "openrouter/deepseek/deepseek-v3.2"


def test_credits_levels():
    cfg = type("C", (), {"credits_warn_usd": 2.0, "credits_warn_days": 3.0})()
    mk = lambda **kw: g.credits_finding(cfg, {"backend": "openrouter", **kw})
    assert mk(remaining=48.4, usage_daily=0, usage_weekly=1.58).level == g.OK
    assert mk(remaining=1.5, usage_daily=0, usage_weekly=0.1).level == g.WARN       # under $2
    assert mk(remaining=10, usage_daily=5, usage_weekly=35).level == g.WARN         # 2 days left
    assert mk(remaining=0, usage_weekly=1).level == g.CRIT
    assert mk(rejected=True, error="key rejected").level == g.CRIT
    assert mk(remaining=None, usage_weekly=1, usage_daily=0).level == g.UNKNOWN


def test_key_info_uses_limit_remaining_then_account_credits(tmp_path):
    net = FakeNet()
    info = g.openrouter_key_info(net, "https://openrouter.ai/api", "k", 5)
    assert info["remaining"] == 48.420877177 and info["source"] == "key limit"
    net.on("GET", "openrouter.ai/api/v1/key", {"data": {"limit": None, "limit_remaining": None, "usage": 3, "usage_weekly": 1}})
    net.on("GET", "openrouter.ai/api/v1/credits", {"data": {"total_credits": 10, "total_usage": 3}})
    info = g.openrouter_key_info(net, "https://openrouter.ai/api", "k", 5)
    assert info["remaining"] == 7 and info["source"] == "account credits"


def test_secret_never_appears_in_output(tmp_path, capsys):
    from conftest import make_args
    net = FakeNet()
    g.cmd_llm(make_args(tmp_path, probe=True), net=net, now=1.0, environ={})
    out = capsys.readouterr().out
    assert "sk-or-test-not-a-real-key" not in out
