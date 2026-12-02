"""Shared test helpers: a fake network layer fed from recorded fixtures (no real network)."""
import argparse
import json
import os
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
import glguard as g  # noqa: E402

FIX = Path(__file__).parent / "fixtures"
RPC_URL = "https://rpc.testnet-chain.genlayer.com"
WALLET = "0xD15DDF75A32A13c6D6A9bA1FD7b93b37a4F76843"
OPERATOR = "0xc577ed50989b986f65e2fc67a08dae5c068bc729"


def fixture_text(name: str) -> str:
    return (FIX / name).read_text()


def fixture_json(name: str):
    return json.loads(fixture_text(name))


RPC_REC = fixture_json("rpc_clarke.json")
NOW = RPC_REC["now"]


def set_metric(text: str, name: str, value, **labels) -> str:
    """Return metrics text with every sample of `name` (matching labels) set to `value`."""
    out = []
    for line in text.splitlines():
        if line.startswith(name + "{") or line.startswith(name + " "):
            if all(f'{k}="{v}"' in line for k, v in labels.items()):
                line = line.rsplit(" ", 1)[0] + f" {value}"
        out.append(line)
    return "\n".join(out) + "\n"


class FakeNet:
    """Routes by (method, URL substring).  RPC answers come from the recorded real responses."""

    def __init__(self):
        self.calls = []
        self.routes = []
        self.rpc = {k.lower(): v for k, v in RPC_REC["results"].items()}
        self.rpc_errors = {}
        self.default_routes()

    def default_routes(self):
        self.on("GET", "127.0.0.1:9153/health", fixture_json("health.json"))
        self.on("GET", "127.0.0.1:9153/metrics", fixture_text("metrics.txt"))
        self.on("GET", "openrouter.ai/api/v1/models", fixture_json("openrouter_models.json"))
        self.on("GET", "openrouter.ai/api/v1/key", fixture_json("openrouter_key.json"))
        self.on("GET", "network=clarke", fixture_json("portal_clarke.json"))
        self.on("GET", "network=bradbury3", fixture_json("portal_bradbury.json"))

    def on(self, method, substr, response, status=200):
        self.routes = [r for r in self.routes if not (r[0] == method and r[1] == substr)]
        self.routes.append((method, substr, response, status))

    def request(self, method, url, headers=None, json_body=None, timeout=None):
        self.calls.append((method, url, json_body))
        if url == RPC_URL:
            return self._rpc(json_body)
        for m, sub, resp, status in self.routes:
            if m == method and sub in url:
                if isinstance(resp, Exception):
                    raise resp
                r = resp(json_body) if callable(resp) else resp
                return r if isinstance(r, tuple) else (status, r)
        raise g.NetError(f"no route for {method} {url}")

    def _rpc(self, body):
        key = (body["method"] + "|" + json.dumps(body["params"], sort_keys=True)).lower()
        if key in self.rpc_errors:
            return self.rpc_errors[key]
        if key in self.rpc:
            return 200, {"jsonrpc": "2.0", "id": body["id"], "result": self.rpc[key]}
        raise AssertionError(f"unrecorded RPC call: {key}")

    def set_balance(self, wei):
        self.rpc[f'eth_getbalance|["{OPERATOR}", "latest"]'.lower()] = hex(wei)

    def rpc_count(self):
        return sum(1 for c in self.calls if c[1] == RPC_URL)


def make_args(tmp_path, **kw):
    ns = {name: None for name in g.OPTIONS}
    ns.update(config=None, env_file=[str(FIX / "env.sample")], llm_config=str(FIX / "genvm-module-llm.yaml"),
              state_file=str(tmp_path / "state.json"), no_node=False, no_color=True,
              json=False, probe=False, no_llm=False, no_portal=False, verbose=False, alert=False,
              alert_dry_run=False, textfile=None, interval=300.0)
    ns.update(kw)
    return argparse.Namespace(**ns)


def make_ctx(tmp_path, net=None, now=NOW, environ=None, **kw):
    net = net or FakeNet()
    ctx = g.make_ctx(make_args(tmp_path, **kw), net=net, now=now, environ=environ if environ is not None else {})
    ctx.sleep = lambda s: None
    return ctx


@pytest.fixture(autouse=True)
def no_real_sleep(monkeypatch):
    monkeypatch.setattr(g.time, "sleep", lambda s: None)


@pytest.fixture
def net():
    return FakeNet()


@pytest.fixture
def ctx(tmp_path, net):
    return make_ctx(tmp_path, net)


def by_id(findings):
    return {f.id: f for f in findings}
