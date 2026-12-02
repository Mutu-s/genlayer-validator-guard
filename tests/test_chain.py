"""Stake status rules, buffer, epoch ETA, burn rate / runway, RPC client, portal link."""
import json

import pytest

import glguard as g
from conftest import NOW, OPERATOR, RPC_URL, WALLET, FakeNet, by_id, fixture_json, make_ctx

WEI = g.WEI
MIN = 42000 * WEI


def view(**kw):
    base = dict(eBanned=0, ePrimed=0, vStake=MIN, vShares=MIN, dStake=0, dShares=0, vDeposit=0, vWithdrawal=0, hasUnclaimedRewards=False)
    base.update(kw)
    return base


# ---- status rules (same order as the explorer) ------------------------------

@pytest.mark.parametrize("kw,expected", [
    (dict(banned=(5, False)), "banned"),
    (dict(quarantined=(5, False)), "quarantined"),
    (dict(v=view(eBanned=7), epoch=3), "banned"),               # banned until a future epoch
    (dict(v=view(eBanned=3), epoch=3), "pending"),              # ban expired this epoch
    (dict(selectable=True), "active"),
    (dict(v=view(vStake=MIN - 1)), "below-minimum"),
    (dict(), "pending"),
])
def test_validator_status(kw, expected):
    args = dict(banned=None, quarantined=None, selectable=False, epoch=3, v=view())
    args.update(kw)
    assert g.validator_status(args["v"], args["banned"], args["quarantined"], args["selectable"], args["epoch"], MIN) == expected


def test_banned_beats_selectable():
    assert g.validator_status(view(), (9, True), None, True, 1, MIN) == "banned"


# ---- real recorded chain state of our validator ----------------------------

def test_real_recorded_state_pending_with_zero_buffer(tmp_path):
    ctx = make_ctx(tmp_path)
    ctx.ident = {"staking": "0x711d111510Af2Bb35c3929b709677a1E9f8ffce2", "validator": WALLET, "rpc_url": RPC_URL, "address_manager": None}
    f = by_id(g.check_chain(ctx))
    st = f["validator.status"]
    assert st.level == g.OK and st.summary.startswith("pending activation") and "epoch 0" in st.summary
    c = ctx.facts["chain"]
    assert c["operator"].lower() == OPERATOR and c["owner"] and c["epoch"] == 0
    assert 0 < c["next_epoch_eta_s"] < 14 * 86400                      # epoch 0 lasts 14 days
    assert f["validator.stake_buffer"].level == g.WARN                  # stake == minimum -> one slash deactivates
    assert "idleness slash" in f["validator.stake_buffer"].summary
    assert f["operator.gas"].level == g.OK                              # 50 GEN, no history yet


def test_buffer_ok_above_threshold_and_crit_below_minimum(tmp_path):
    ctx = make_ctx(tmp_path)
    ctx.ident = {"staking": "0x711d111510Af2Bb35c3929b709677a1E9f8ffce2", "validator": WALLET, "rpc_url": RPC_URL, "address_manager": None}
    real = g.read_chain

    def fake(rpc, ident, hint, now, stake=None):
        c = real(rpc, ident, hint, now)
        c["view"]["vStake"] = stake
        c["status"] = g.validator_status(c["view"], None, None, False, c["epoch"], c["min_stake"])
        return c
    import unittest.mock as m
    with m.patch.object(g, "read_chain", lambda *a: fake(*a, stake=int(MIN * 1.05))):
        f = by_id(g.check_chain(ctx))
    assert f["validator.stake_buffer"].level == g.OK
    with m.patch.object(g, "read_chain", lambda *a: fake(*a, stake=MIN - 5)):
        f = by_id(g.check_chain(ctx))
    assert f["validator.status"].level == g.CRIT and "below the minimum" in f["validator.status"].summary


def test_banned_validator_is_critical(tmp_path):
    import unittest.mock as m
    ctx = make_ctx(tmp_path)
    ctx.ident = {"staking": "0x711d111510Af2Bb35c3929b709677a1E9f8ffce2", "validator": WALLET, "rpc_url": RPC_URL, "address_manager": None}
    real = g.read_chain

    def banned(*a):
        c = real(*a)
        c.update(status="banned", banned_until=4)
        return c
    with m.patch.object(g, "read_chain", banned):
        st = by_id(g.check_chain(ctx))["validator.status"]
    assert st.level == g.CRIT and "until epoch 4" in st.summary


def test_chain_failure_is_unknown_not_crash(tmp_path):
    net = FakeNet()
    net.on("POST", "x", None)
    net.request = lambda *a, **k: (_ for _ in ()).throw(g.NetError("boom"))
    ctx = make_ctx(tmp_path, net)
    ctx.ident = {"staking": "0x711d111510Af2Bb35c3929b709677a1E9f8ffce2", "validator": WALLET, "rpc_url": RPC_URL, "address_manager": None}
    (f,) = g.check_chain(ctx)
    assert f.level == g.UNKNOWN and "boom" in f.summary


def test_staking_resolved_from_address_manager_when_preset_has_none(tmp_path):
    net = FakeNet()
    am = g.NETWORKS["bradbury"]["address_manager"]
    data = g.call_data_string("getAddress(string)", "Staking")
    net.rpc[f'eth_call|[{{"data": "{data}", "to": "{am}"}}, "latest"]'.lower()] = "0x" + "0" * 24 + "711d111510af2bb35c3929b709677a1e9f8ffce2"
    ctx = make_ctx(tmp_path, net)
    ident = {"staking": None, "address_manager": am, "validator": WALLET}
    c = g.read_chain(ctx_rpc(ctx), ident, None, NOW)
    assert ident["staking"].lower() == "0x711d111510af2bb35c3929b709677a1e9f8ffce2" and c["epoch"] == 0


def ctx_rpc(ctx):
    return g.Rpc(ctx.net, RPC_URL, 0, lambda s: None)


# ---- RPC client ------------------------------------------------------------

def test_rpc_retries_on_429_and_on_rate_limit_code():
    slept = []
    seq = [(429, "slow down"), (200, {"error": {"code": -32017, "message": "limit"}}), (200, {"result": "0x1"})]

    class N:
        def request(self, *a, **k):
            return seq.pop(0)
    rpc = g.Rpc(N(), "u", 0, slept.append)
    assert rpc.call("eth_blockNumber", []) == "0x1"
    assert len(slept) >= 2 and slept[-1] > slept[0]  # exponential backoff


def test_rpc_gives_up_after_retries_and_reports_errors():
    class Always429:
        def request(self, *a, **k):
            return 429, ""
    with pytest.raises(g.NetError, match="rate limited"):
        g.Rpc(Always429(), "u", 0, lambda s: None).call("x", [])

    class Err:
        def request(self, *a, **k):
            return 200, {"error": {"code": -32000, "message": "execution reverted"}}
    with pytest.raises(g.NetError, match="reverted"):
        g.Rpc(Err(), "u", 0, lambda s: None).call("x", [])


def test_reads_are_sequential_single_requests(tmp_path):
    net = FakeNet()
    ctx = make_ctx(tmp_path, net)
    ctx.ident = {"staking": "0x711d111510Af2Bb35c3929b709677a1E9f8ffce2", "validator": WALLET, "rpc_url": RPC_URL, "address_manager": None}
    g.check_chain(ctx)
    bodies = [c[2] for c in net.calls if c[1] == RPC_URL]
    assert bodies and all(isinstance(b, dict) for b in bodies)  # never a JSON-RPC batch (list)
    assert len(bodies) <= 14


# ---- burn rate / runway -------------------------------------------------------

H = 3600


def test_burn_rate_ignores_top_ups():
    s = [{"t": 0, "bal": 10 * WEI}, {"t": 2 * H, "bal": 9 * WEI}, {"t": 4 * H, "bal": 59 * WEI},   # +50 top-up
         {"t": 6 * H, "bal": 58 * WEI}]
    rate, method = g.burn_rate(s, now=6 * H)
    assert rate == pytest.approx(2 * WEI / (6 * H) * H)  # 2 GEN spent in 6 h, top-up not counted
    assert "top-ups ignored" in method


def test_burn_rate_prefers_gas_spent_counter_and_handles_absence():
    s = [{"t": 0, "bal": 10 * WEI, "gas": 100.0}, {"t": 2 * H, "bal": 90 * WEI, "gas": 100.0 + 4 * WEI}]
    rate, method = g.burn_rate(s, 2 * H)
    assert method == "gas_spent_wei_total" and rate == pytest.approx(2 * WEI)
    assert g.burn_rate([{"t": 0, "bal": 1}], 10) == (None, None)
    assert g.burn_rate([{"t": 0, "bal": 5}, {"t": 60, "bal": 4}], 60) == (None, None)   # span too short


def test_burn_rate_window_is_24h():
    s = [{"t": 0, "bal": 100 * WEI}, {"t": 30 * H, "bal": 50 * WEI}, {"t": 36 * H, "bal": 49 * WEI}]
    rate, _ = g.burn_rate(s, 36 * H)  # the first sample is outside the window
    assert rate == pytest.approx(1 * WEI / 6)


def run_gas(tmp_path, net, now, balance):
    net.set_balance(balance)
    ctx = make_ctx(tmp_path, net, now=now)
    ctx.node = {"samples": None}
    ctx.ident = {"staking": "0x711d111510Af2Bb35c3929b709677a1E9f8ffce2", "validator": WALLET, "rpc_url": RPC_URL, "address_manager": None}
    f = by_id(g.check_chain(ctx))["operator.gas"]
    ctx.state.save()
    return f


def test_runway_levels_with_persisted_samples(tmp_path):
    net = FakeNet()
    t0 = NOW
    assert run_gas(tmp_path, net, t0, 10 * WEI).level == g.OK                          # first run: no history
    # 2 hours later 1 GEN gone -> 0.5 GEN/h; 9 GEN left = 18 h runway -> CRIT (< 24 h)
    f = run_gas(tmp_path, net, t0 + 2 * H, 9 * WEI)
    assert f.level == g.CRIT and "runway 18.0 h" in f.summary and "genlayer account send" in f.action and OPERATOR in f.action
    # top-up to 100 GEN: burn rate unchanged (increase ignored), runway 200 h -> OK
    f = run_gas(tmp_path, net, t0 + 4 * H, 100 * WEI)
    assert f.level == g.OK
    # 100 -> 99.9 over next 2 h: still lots of runway
    f = run_gas(tmp_path, net, t0 + 6 * H, int(99.9 * WEI))
    assert f.level == g.OK


def test_runway_warn_band_and_absolute_floor(tmp_path):
    net = FakeNet()
    run_gas(tmp_path, net, NOW, 40 * WEI)
    f = run_gas(tmp_path, net, NOW + 4 * H, 38 * WEI)       # 0.5 GEN/h -> 76 h runway
    assert f.level == g.OK
    f = run_gas(tmp_path, net, NOW + 8 * H, 36 * WEI - 2 * WEI)  # 34 GEN, ~0.75/h avg -> ~45 h
    assert f.level == g.WARN and "Plan a top-up" in f.action
    net2 = FakeNet()
    assert run_gas(tmp_path / "x", net2, NOW, int(0.005 * WEI)).level == g.CRIT     # below 0.01 GEN, no history needed


# ---- portal -----------------------------------------------------------------------

def portal_ctx(tmp_path, net=None, network="clarke", validator=WALLET, chain_op=None, chain_status=None):
    ctx = make_ctx(tmp_path, net)
    ctx.ident = {"portal_network": g.NETWORKS[network]["portal_network"], "validator": validator}
    if chain_op:
        ctx.facts["chain"] = {"operator": chain_op, "status": chain_status}
    return ctx


def test_portal_listed_and_linked(tmp_path):
    ctx = portal_ctx(tmp_path, chain_op=OPERATOR, chain_status="pending")
    (f,) = g.check_portal(ctx)
    assert f.level == g.OK and "'0xHub'" in f.summary and "inactive" in f.summary
    assert ctx.facts["portal"]["linked"] is True


def test_portal_not_listed_and_not_linked_and_mismatch(tmp_path):
    (f,) = g.check_portal(portal_ctx(tmp_path, validator="0x" + "ab" * 20))
    assert f.level == g.WARN and "not listed" in f.summary
    data = fixture_json("portal_clarke.json")
    data["wallets"][0]["operator_user"] = None
    net = FakeNet()
    net.on("GET", "network=clarke", data)
    (f,) = g.check_portal(portal_ctx(tmp_path, net))
    assert f.level == g.WARN and "not linked" in f.summary
    (f,) = g.check_portal(portal_ctx(tmp_path, chain_op="0x" + "cd" * 20))
    assert f.level == g.WARN and "differs" in f.summary


def test_portal_chain_active_but_portal_inactive_is_noted(tmp_path):
    (f,) = g.check_portal(portal_ctx(tmp_path, chain_op=OPERATOR, chain_status="active"))
    assert "not caught up" in f.summary


def test_portal_unreachable_is_unknown(tmp_path):
    net = FakeNet()
    net.on("GET", "network=clarke", g.NetError("dns"))
    (f,) = g.check_portal(portal_ctx(tmp_path, net))
    assert f.level == g.UNKNOWN
    net.on("GET", "network=clarke", "<html>", status=502)
    (f,) = g.check_portal(portal_ctx(tmp_path, net))
    assert f.level == g.UNKNOWN


def test_portal_bradbury_uses_bradbury3_network_name(tmp_path):
    w = fixture_json("portal_bradbury.json")["wallets"][0]["address"]
    ctx = portal_ctx(tmp_path, network="bradbury", validator=w)
    (f,) = g.check_portal(ctx)
    assert f.level == g.OK and "active" in f.summary
