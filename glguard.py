#!/usr/bin/env python3
"""glguard - validator guard for GenLayer nodes (genlayer-validator-guard).

Single file, standard library only (Python 3.10+).  PyYAML is used when it is
importable, otherwise a small YAML-subset parser reads the node's LLM config.

Run by hand or from a systemd timer:

    glguard check [--json] [--probe] [--no-llm] [--no-portal] [--alert]
    glguard llm [--probe]
    glguard status
    glguard watch --interval 300

MIT License - Copyright (c) 2026 0xHub
"""
from __future__ import annotations

import argparse
import configparser
import glob
import json
import os
import re
import socket
import sys
import tempfile
import time
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from datetime import datetime
from decimal import Decimal
from types import SimpleNamespace
from typing import Any, Callable

VERSION = "0.1.0"

OK, WARN, CRIT, UNKNOWN = "OK", "WARN", "CRIT", "UNKNOWN"
_RANK = {OK: 0, UNKNOWN: 0, WARN: 1, CRIT: 2}
WEI = 10**18

NETWORKS = {
    "clarke": {
        "address_manager": "0xA79dA7c238905fD0F10298cD579B0733ad1B1d0E",
        "staking": "0x711d111510Af2Bb35c3929b709677a1E9f8ffce2",
        "rpc_url": "https://rpc.testnet-chain.genlayer.com",
        "portal_network": "clarke",
    },
    "bradbury": {
        "address_manager": "0x0192C6C9482251790965B7136352B26234d81d79",
        "staking": None,  # resolved through the AddressManager
        "rpc_url": "https://rpc.testnet-chain.genlayer.com",
        "portal_network": "bradbury3",
    },
}
PORTAL_URL = "https://portal-admin.genlayer.foundation/api/v1/validators/wallets/?network={network}"

# name -> (type, default).  Same name as flag / GLGUARD_<NAME> env var / config key.
OPTIONS: dict[str, tuple[type, Any]] = {
    "node_dir": (str, None), "ops_url": (str, "http://127.0.0.1:9153"),
    "rpc_url": (str, None), "network": (str, None), "validator": (str, None),
    "operator": (str, None), "staking": (str, None), "address_manager": (str, None),
    "llm_config": (str, None), "portal_url": (str, None),
    "state_file": (str, "~/.local/state/glguard/state.json"),
    "tg_token": (str, None), "tg_chat": (str, None),
    "discord_webhook": (str, None), "webhook_url": (str, None),
    "runway_warn_h": (float, 72.0), "runway_crit_h": (float, 24.0),
    "crit_balance_gen": (float, 0.01), "buffer_warn_ratio": (float, 1.01),
    "credits_warn_usd": (float, 2.0), "credits_warn_days": (float, 3.0),
    "disk_warn": (float, 80.0), "disk_crit": (float, 90.0),
    "blocks_behind_warn": (float, 100.0), "blocks_behind_crit": (float, 1000.0),
    "counter_hold_min": (float, 60.0), "renotify_hours": (float, 6.0),
    "rpc_gap_s": (float, 0.16), "http_timeout": (float, 15.0),
}


class ConfigError(Exception):
    """Bad or missing configuration (exit code 3)."""


# --------------------------------------------------------------------------- keccak-256

_RC = [
    0x0000000000000001, 0x0000000000008082, 0x800000000000808A, 0x8000000080008000,
    0x000000000000808B, 0x0000000080000001, 0x8000000080008081, 0x8000000000008009,
    0x000000000000008A, 0x0000000000000088, 0x0000000080008009, 0x000000008000000A,
    0x000000008000808B, 0x800000000000008B, 0x8000000000008089, 0x8000000000008003,
    0x8000000000008002, 0x8000000000000080, 0x000000000000800A, 0x800000008000000A,
    0x8000000080008081, 0x8000000000008080, 0x0000000080000001, 0x8000000080008008,
]
_ROT = [[0, 36, 3, 41, 18], [1, 44, 10, 45, 2], [62, 6, 43, 15, 61], [28, 55, 25, 21, 56], [27, 20, 39, 8, 14]]
_M64 = (1 << 64) - 1


def _rol(v: int, n: int) -> int:
    n %= 64
    return ((v << n) | (v >> (64 - n))) & _M64 if n else v


def _keccak_f(s: list[int]) -> list[int]:
    for rc in _RC:
        c = [s[x] ^ s[x + 5] ^ s[x + 10] ^ s[x + 15] ^ s[x + 20] for x in range(5)]
        d = [c[(x - 1) % 5] ^ _rol(c[(x + 1) % 5], 1) for x in range(5)]
        s = [s[i] ^ d[i % 5] for i in range(25)]
        b = [0] * 25
        for x in range(5):
            for y in range(5):
                b[y + 5 * ((2 * x + 3 * y) % 5)] = _rol(s[x + 5 * y], _ROT[x][y])
        s = [b[x + 5 * y] ^ (~b[(x + 1) % 5 + 5 * y] & b[(x + 2) % 5 + 5 * y]) for y in range(5) for x in range(5)]
        s[0] ^= rc
    return s


def keccak256(data: bytes) -> bytes:
    """Keccak-256 (the Ethereum variant, padding 0x01 - not NIST SHA3)."""
    rate = 136
    padded = bytearray(data) + b"\x01"
    padded += b"\x00" * (-len(padded) % rate)
    padded[-1] |= 0x80
    state = [0] * 25
    for off in range(0, len(padded), rate):
        for i in range(rate // 8):
            state[i] ^= int.from_bytes(padded[off + 8 * i: off + 8 * i + 8], "little")
        state = _keccak_f(state)
    return b"".join(v.to_bytes(8, "little") for v in state)[:32]


def selector(signature: str) -> str:
    return keccak256(signature.encode()).hex()[:8]


# --------------------------------------------------------------------------- minimal ABI codec
# Types: "uint" | "address" | "bool" | ("arr", T) | ("tup", [T, ...])

def _is_dyn(t) -> bool:
    return isinstance(t, tuple) and (t[0] == "arr" or any(_is_dyn(x) for x in t[1]))


def _head_size(t) -> int:
    if _is_dyn(t):
        return 32
    if isinstance(t, tuple):
        return sum(_head_size(x) for x in t[1])
    return 32


def _decode_at(t, buf: str, pos: int, base: int):
    def word(p: int) -> str:
        w = buf[p * 2: p * 2 + 64]
        if len(w) < 64:
            raise ValueError("ABI data too short")
        return w
    if _is_dyn(t):
        return _decode_dyn(t, buf, base + int(word(pos), 16))
    if isinstance(t, tuple):
        out, p = [], pos
        for x in t[1]:
            out.append(_decode_at(x, buf, p, pos))
            p += _head_size(x)
        return out
    raw = word(pos)
    if t == "address":
        return "0x" + raw[24:]
    if t == "bool":
        return int(raw, 16) != 0
    return int(raw, 16)


def _decode_dyn(t, buf: str, off: int):
    if t[0] == "arr":
        n = int(buf[off * 2: off * 2 + 64], 16)
        start, step = off + 32, _head_size(t[1])
        return [_decode_at(t[1], buf, start + i * step, start) for i in range(n)]
    out, p = [], off
    for x in t[1]:
        out.append(_decode_at(x, buf, p, off))
        p += _head_size(x)
    return out


def abi_decode(types: list, hexdata: str) -> list:
    buf = (hexdata or "").removeprefix("0x")
    if len(buf) < 64:
        raise ValueError("empty call result")
    top = ("tup", types)
    return _decode_dyn(top, buf, 0) if _is_dyn(top) else _decode_at(top, buf, 0, 0)


def _word(v: int) -> str:
    return f"{v:064x}"


def call_data(signature: str, args: tuple = ()) -> str:
    out = selector(signature)
    for a in args:
        out += a.lower().removeprefix("0x").rjust(64, "0") if isinstance(a, str) else _word(a)
    return "0x" + out


def call_data_string(signature: str, text: str) -> str:
    raw = text.encode()
    body = raw.hex().ljust(max(1, -(-len(raw) // 32)) * 64, "0")
    return "0x" + selector(signature) + _word(32) + _word(len(raw)) + body


VIEW_T = ("tup", ["uint"] * 8 + ["bool"])
BAN_T = ("arr", ("tup", ["address", "uint", "bool"]))


# --------------------------------------------------------------------------- YAML

def _strip_comment(s: str) -> str:
    quote = None
    for i, ch in enumerate(s):
        if quote:
            if ch == quote:
                quote = None
        elif ch in "\"'" and (i == 0 or s[i - 1] in " \t:{[,"):
            quote = ch
        elif ch == "#" and (i == 0 or s[i - 1] in " \t"):
            return s[:i].rstrip()
    return s.rstrip()


def _scalar(s: str):
    s = s.strip()
    if s[:1] in ("{", "["):
        val, end = _flow(s, 0)
        if s[end:].strip():
            raise ValueError(f"trailing text after flow value: {s!r}")
        return val
    if len(s) >= 2 and s[0] == s[-1] and s[0] in "\"'":
        inner = s[1:-1]
        return inner.replace('\\"', '"').replace("\\\\", "\\") if s[0] == '"' else inner.replace("''", "'")
    low = s.lower()
    if low in ("true", "false"):
        return low == "true"
    if low in ("null", "~", ""):
        return None
    if re.fullmatch(r"[-+]?\d+", s):
        return int(s)
    if re.fullmatch(r"[-+]?(\d+\.\d*|\.\d+|\d+)([eE][-+]?\d+)?", s):
        return float(s)
    return s


def _flow(s: str, i: int):
    """Parse a flow collection ({a: 1, b: [x]}) starting at s[i]; return (value, next index)."""
    def skip(j: int) -> int:
        while j < len(s) and s[j] in " \t":
            j += 1
        return j

    def item(j: int, stop: str):
        j = skip(j)
        if s[j] in "{[":
            return _flow(s, j)
        if s[j] in "\"'":
            k = s.index(s[j], j + 1)
            return _scalar(s[j: k + 1]), k + 1
        k = j
        while k < len(s) and s[k] not in stop + ",}]":
            k += 1
        return _scalar(s[j:k]), k

    close = "}" if s[i] == "{" else "]"
    j = skip(i + 1)
    out: Any = {} if close == "}" else []
    while True:
        j = skip(j)
        if j >= len(s):
            raise ValueError("unterminated flow collection")
        if s[j] == close:
            return out, j + 1
        if close == "}":
            key, j = item(j, ":")
            j = skip(j)
            if s[j] != ":":
                raise ValueError(f"expected ':' in flow map: {s!r}")
            val, j = item(j + 1, "")
            out[key] = val
        else:
            val, j = item(j, "")
            out.append(val)
        j = skip(j)
        if j < len(s) and s[j] == ",":
            j += 1


def _split_key(content: str) -> tuple[str, str]:
    if content[0] in "\"'":
        j = content.index(content[0], 1)
        rest = content[j + 1:].strip()
        if not rest.startswith(":"):
            raise ValueError(f"cannot parse line: {content!r}")
        return content[1:j], rest[1:].strip()
    # plain keys may contain ':' (llama3:70b:) - the separator is the first ': ' or a trailing ':'
    first = content.find(": ")
    if first != -1:
        return content[:first].strip(), content[first + 2:].strip()
    if content.endswith(":"):
        return content[:-1].strip(), ""
    raise ValueError(f"cannot parse line: {content!r}")


def mini_yaml(text: str) -> Any:
    """Parse the YAML subset used by GenVM configs: nested maps, flow maps/lists, scalars,
    comments, block scalars (skipped), simple '- item' lists.  Anything else raises ValueError."""
    raw = text.splitlines()
    lines: list[list] = []
    i = 0
    while i < len(raw):
        ln = raw[i]
        i += 1
        if not ln.strip() or ln.strip().startswith("#"):
            continue
        indent = len(ln) - len(ln.lstrip(" "))
        content = _strip_comment(ln.strip())
        m = re.search(r":\s+[|>][+-]?\d*$", content)
        if m:  # block scalar: drop its body, keep an empty string as value
            content = content[: m.start() + 1] + ' ""'
            while i < len(raw) and (not raw[i].strip() or len(raw[i]) - len(raw[i].lstrip(" ")) > indent):
                i += 1
        lines.append([indent, content])

    def parse_list(pos: int, indent: int):
        out = []
        while pos < len(lines) and lines[pos][0] == indent and lines[pos][1].startswith("- "):
            item = lines[pos][1][2:].strip()
            if re.match(r"""^("[^"]*"|'[^']*'|[^\s:"'][^:]*):(\s|$)""", item) and not item.startswith(("{", "[")):
                raise ValueError("lists of maps are not supported by the fallback parser (install PyYAML)")
            out.append(_scalar(item))
            pos += 1
        return out, pos

    def parse_map(pos: int, indent: int):
        out: dict = {}
        while pos < len(lines):
            ind, content = lines[pos]
            if ind < indent:
                break
            if ind > indent:
                raise ValueError(f"unexpected indentation near {content!r}")
            key, rest = _split_key(content)
            pos += 1
            if rest:
                out[key] = _scalar(rest)
            elif pos < len(lines) and lines[pos][0] > indent:
                child = lines[pos][0]
                out[key], pos = parse_list(pos, child) if lines[pos][1].startswith("- ") else parse_map(pos, child)
            else:
                out[key] = None
        return out, pos

    if not lines:
        return {}
    doc, _ = parse_map(0, lines[0][0])
    return doc


def load_yaml(text: str, prefer_pyyaml: bool = True) -> Any:
    if prefer_pyyaml:
        try:
            import yaml  # type: ignore
            return yaml.safe_load(text)
        except ImportError:
            pass
    return mini_yaml(text)


# --------------------------------------------------------------------------- env / config files

def parse_env_text(text: str) -> dict[str, str]:
    """KEY=VALUE lines (optional 'export', quotes, comments).  Never evaluated, never expanded."""
    out: dict[str, str] = {}
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        line = line.removeprefix("export ").strip()
        key, _, val = line.partition("=")
        val = val.strip()
        if len(val) >= 2 and val[0] == val[-1] and val[0] in "\"'":
            val = val[1:-1]
        else:
            val = re.sub(r"\s+#.*$", "", val)
        out[key.strip()] = val
    return out


def load_env_files(paths: list[str]) -> dict[str, str]:
    env: dict[str, str] = {}
    for p in paths:
        with open(os.path.expanduser(p), encoding="utf-8") as fh:
            env.update(parse_env_text(fh.read()))
    return env


def load_config_file(path: str) -> dict[str, Any]:
    """TOML (.toml, needs Python 3.11+) or INI with a [glguard] section."""
    path = os.path.expanduser(path)
    if path.endswith(".toml"):
        try:
            import tomllib
        except ImportError:
            raise ConfigError("TOML config needs Python 3.11+; use an INI file ([glguard] section) instead")
        with open(path, "rb") as fh:
            data = tomllib.load(fh)
        return data.get("glguard", data)
    cp = configparser.ConfigParser(interpolation=None)
    if not cp.read(path, encoding="utf-8"):
        raise ConfigError(f"cannot read config file {path}")
    return dict(cp["glguard"]) if cp.has_section("glguard") else {}


def build_cfg(args: argparse.Namespace, environ: dict[str, str] | None = None) -> SimpleNamespace:
    """flag > GLGUARD_<NAME> env > config file > default."""
    environ = os.environ if environ is None else environ
    file_cfg: dict[str, Any] = {}
    cfg_path = getattr(args, "config", None) or environ.get("GLGUARD_CONFIG")
    if cfg_path:
        file_cfg = load_config_file(cfg_path)
    out: dict[str, Any] = {}
    for name, (typ, default) in OPTIONS.items():
        val = getattr(args, name, None)
        if val is None:
            val = environ.get("GLGUARD_" + name.upper())
        if val is None:
            val = file_cfg.get(name)
        if val is None:
            val = default
        try:
            out[name] = typ(val) if val is not None else None
        except (TypeError, ValueError):
            raise ConfigError(f"option {name}: bad value {val!r}")
    if not out["node_dir"]:
        out["node_dir"] = detect_node_dir()
    env_files = list(getattr(args, "env_file", None) or [])
    if not env_files and out["node_dir"]:
        env_files = [os.path.join(os.path.expanduser(out["node_dir"]), ".env")]
    out["env_files"] = env_files
    out["state_file"] = os.path.expanduser(out["state_file"])
    if out["network"] and out["network"] not in NETWORKS:
        raise ConfigError(f"unknown network {out['network']!r}; known: {', '.join(NETWORKS)}")
    return SimpleNamespace(**out)


# --------------------------------------------------------------------------- network layer

class NetError(Exception):
    pass


class Net:
    """HTTP in one place so tests can swap it.  request() -> (status, parsed JSON or text)."""

    def __init__(self, timeout: float = 15.0):
        self.timeout = timeout

    def request(self, method: str, url: str, headers: dict | None = None, json_body: Any = None,
                timeout: float | None = None) -> tuple[int, Any]:
        data = None
        hdrs = {"User-Agent": f"glguard/{VERSION}", "Accept": "application/json"}
        hdrs.update(headers or {})
        if json_body is not None:
            data = json.dumps(json_body).encode()
            hdrs["Content-Type"] = "application/json"
        req = urllib.request.Request(url, data=data, headers=hdrs, method=method)
        try:
            with urllib.request.urlopen(req, timeout=timeout or self.timeout) as resp:
                status, body = resp.status, resp.read()
        except urllib.error.HTTPError as exc:
            status, body = exc.code, exc.read()
        except (urllib.error.URLError, socket.timeout, TimeoutError, ConnectionError, OSError) as exc:
            reason = getattr(exc, "reason", exc)
            raise NetError(f"{method} {_host(url)}: {type(reason).__name__}: {reason}") from None
        text = body.decode("utf-8", "replace")
        try:
            return status, json.loads(text)
        except ValueError:
            return status, text


def _host(url: str) -> str:
    m = re.match(r"https?://([^/]+)", url)
    return m.group(1) if m else url


class Rpc:
    """Sequential JSON-RPC client with a small gap between calls and 429 retries (public RPC limits)."""

    def __init__(self, net, url: str, gap: float = 0.16, sleep: Callable[[float], None] = time.sleep):
        self.net, self.url, self.gap, self.sleep = net, url, gap, sleep
        self._last = 0.0
        self._id = 0

    def call(self, method: str, params: list) -> Any:
        for attempt in range(6):
            wait = self._last + self.gap - time.monotonic()
            if wait > 0:
                self.sleep(wait)
            self._last = time.monotonic()
            self._id += 1
            status, body = self.net.request("POST", self.url, json_body={"jsonrpc": "2.0", "id": self._id, "method": method, "params": params})
            err = body.get("error") if isinstance(body, dict) else None
            limited = status == 429 or (isinstance(err, dict) and err.get("code") == -32017)
            if limited and attempt < 5:
                self.sleep(min(8.0, 0.6 * 2 ** attempt))
                continue
            if limited:
                raise NetError("RPC rate limited (429) after retries")
            if err:
                raise NetError(f"RPC {method}: {err.get('message', err)}")
            if status != 200 or not isinstance(body, dict) or "result" not in body:
                raise NetError(f"RPC {method}: HTTP {status}")
            return body["result"]
        raise NetError("unreachable")

    def eth_call(self, to: str, data: str) -> str:
        return self.call("eth_call", [{"to": to, "data": data}, "latest"])

    def read(self, to: str, signature: str, types: list, args: tuple = ()) -> list:
        return abi_decode(types, self.eth_call(to, call_data(signature, args)))


# --------------------------------------------------------------------------- findings

@dataclass
class Finding:
    id: str
    level: str
    summary: str
    action: str | None = None
    detail: str | None = None
    data: dict = field(default_factory=dict)

    def as_dict(self) -> dict:
        return {"id": self.id, "level": self.level, "summary": self.summary, "action": self.action,
                "detail": self.detail, "data": self.data}


def worst(levels) -> str:
    out = OK
    for lv in levels:
        if _RANK[lv] > _RANK[out]:
            out = lv
    return out


def exit_code(findings: list[Finding]) -> int:
    return _RANK[worst(f.level for f in findings)]


def short(addr: str | None) -> str:
    return f"{addr[:6]}…{addr[-4:]}" if addr and len(addr) > 12 else str(addr)


def gen(wei: int | None, nd: int = 4) -> str:
    if wei is None:
        return "n/a"
    return f"{Decimal(wei) / WEI:,.{nd}f} GEN"


def hours(h: float | None) -> str:
    if h is None:
        return "n/a"
    if h >= 48:
        return f"{h / 24:.1f} days"
    return f"{h:.1f} h"


def span(seconds: float) -> str:
    s = int(max(0, seconds))
    d, rem = divmod(s, 86400)
    h, rem = divmod(rem, 3600)
    m = rem // 60
    return f"{d}d {h}h" if d else f"{h}h {m:02d}m" if h else f"{m}m"


# --------------------------------------------------------------------------- state file

class State:
    """Small JSON file: balance samples, counter baselines, alert dedupe, cached identity."""

    KEEP_S = 7 * 86400

    def __init__(self, path: str | None):
        self.path = path
        self.data: dict = {"version": 1, "samples": [], "counters": {}, "alerts": {}, "identity": {}}
        if path and os.path.exists(path):
            try:
                with open(path, encoding="utf-8") as fh:
                    loaded = json.load(fh)
                if isinstance(loaded, dict):
                    self.data.update(loaded)
            except (OSError, ValueError):
                pass  # unreadable state is rebuilt, never fatal

    def save(self) -> str | None:
        if not self.path:
            return None
        try:
            _atomic_write(self.path, json.dumps(self.data, indent=1), mode=0o600)
        except OSError as exc:
            return f"cannot write state file {self.path}: {exc}"
        return None

    def add_sample(self, now: float, balance_wei: int, gas_spent: float | None) -> None:
        samples = self.data["samples"]
        if samples and now - samples[-1]["t"] < 60 and samples[-1]["bal"] == balance_wei:
            return
        row = {"t": int(now), "bal": balance_wei}
        if gas_spent is not None:
            row["gas"] = gas_spent
        samples.append(row)
        self.data["samples"] = [s for s in samples if now - s["t"] <= self.KEEP_S][-4000:]

    def counter(self, name: str, value: float, now: float, hold_s: float) -> tuple[float, bool]:
        """Record a monotonic counter.  Returns (increase since last run, flagged), where flagged
        stays True for hold_s after the last increase (so a 5-minute timer cannot miss it)."""
        row = self.data["counters"].get(name)
        inc = 0.0
        if row and value >= row["value"]:
            inc = value - row["value"]
        last_inc = row.get("last_inc") if row else None
        if inc > 0:
            last_inc = now
        self.data["counters"][name] = {"value": value, "t": int(now), "last_inc": last_inc}
        return inc, bool(last_inc and now - last_inc <= hold_s)


def _atomic_write(path: str, text: str, mode: int = 0o644) -> None:
    d = os.path.dirname(os.path.abspath(path))
    os.makedirs(d, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=d, prefix=".glguard-")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(text)
        os.chmod(tmp, mode)
        os.replace(tmp, path)
    except BaseException:
        if os.path.exists(tmp):
            os.unlink(tmp)
        raise


def burn_rate(samples: list[dict], now: float, window_s: float = 86400, min_span_s: float = 1800) -> tuple[float | None, str | None]:
    """Wei per hour spent over the last window.  Balance increases (top-ups) are ignored; when the
    node exports gas_spent_wei_total that counter is preferred.  (None, None) when too little data."""
    pts = [s for s in samples if now - window_s <= s["t"] <= now]
    if len(pts) < 2:
        return None, None
    elapsed = pts[-1]["t"] - pts[0]["t"]
    if elapsed < min_span_s:
        return None, None
    gas = [s["gas"] for s in pts if "gas" in s]
    if len(gas) >= 2 and gas[-1] >= gas[0]:
        return (gas[-1] - gas[0]) / elapsed * 3600, "gas_spent_wei_total"
    spent = sum(max(0, a["bal"] - b["bal"]) for a, b in zip(pts, pts[1:]))
    return spent / elapsed * 3600, "balance decreases (top-ups ignored)"


# --------------------------------------------------------------------------- Prometheus text parsing

_SAMPLE_RE = re.compile(r'^([a-zA-Z_:][a-zA-Z0-9_:]*)(?:\{(.*)\})?\s+(\S+)(?:\s+\d+)?$')
_LABEL_RE = re.compile(r'([a-zA-Z_][a-zA-Z0-9_]*)="((?:[^"\\]|\\.)*)"')


def parse_prom(text: str) -> list[tuple[str, dict, float]]:
    out = []
    for line in text.splitlines():
        if not line or line.startswith("#"):
            continue
        m = _SAMPLE_RE.match(line.strip())
        if not m:
            continue
        labels = {k: v.replace('\\"', '"').replace("\\\\", "\\") for k, v in _LABEL_RE.findall(m.group(2) or "")}
        try:
            out.append((m.group(1), labels, float(m.group(3))))
        except ValueError:
            continue
    return out


def metric(samples, name: str, agg: Callable = sum, **labels) -> float | None:
    vals = [v for n, lb, v in samples if n == name and all(lb.get(k) == want for k, want in labels.items())]
    return agg(vals) if vals else None


# --------------------------------------------------------------------------- context + identity

@dataclass
class Ctx:
    cfg: SimpleNamespace
    net: Any
    state: State
    now: float
    env: dict = field(default_factory=dict)
    sleep: Callable[[float], None] = lambda s: time.sleep(s)
    node: dict = field(default_factory=dict)       # health / metrics / errors
    ident: dict = field(default_factory=dict)
    facts: dict = field(default_factory=dict)
    _rpc: Rpc | None = None

    @property
    def rpc(self) -> Rpc:
        if self._rpc is None:
            self._rpc = Rpc(self.net, self.ident["rpc_url"], self.cfg.rpc_gap_s, self.sleep)
        return self._rpc


def fetch_node(ctx: Ctx) -> None:
    node: dict = {"health": None, "samples": None, "errors": []}
    base = ctx.cfg.ops_url.rstrip("/")
    try:
        status, body = ctx.net.request("GET", base + "/health", timeout=8)
        if isinstance(body, dict) and "conditions" in body:
            node["health"] = body
        else:
            node["errors"].append(f"/health: HTTP {status}, no conditions")
    except NetError as exc:
        node["errors"].append(str(exc))
    try:
        status, body = ctx.net.request("GET", base + "/metrics", timeout=8)
        if status == 200 and isinstance(body, str):
            node["samples"] = parse_prom(body)
        else:
            node["errors"].append(f"/metrics: HTTP {status}")
    except NetError as exc:
        node["errors"].append(str(exc))
    ctx.node = node


def resolve_identity(ctx: Ctx) -> None:
    """flag/env/config > node's own genlayer_node_info > cached from last run > network preset."""
    cfg = ctx.cfg
    info: dict = {}
    if ctx.node.get("samples"):
        for name, labels, _ in ctx.node["samples"]:
            if name == "genlayer_node_info":
                info = labels
                break
    if not info and ctx.node.get("health"):
        h = ctx.node["health"]
        info = {"network": h.get("network"), "node": h.get("validator_address"), "version": h.get("node_version"),
                "genvm_version": h.get("genvm_version")}
    cached = ctx.state.data.get("identity") or {}
    node_net = info.get("network")
    explicit_net = cfg.network
    if info:
        in_scope = not explicit_net or explicit_net == node_net
        src = info if in_scope else {}
    else:  # node unreachable: reuse what the last successful run learned, if it is the same network
        in_scope = not explicit_net or not cached.get("network") or cached["network"] == explicit_net
        src = cached if in_scope else {}
    network = explicit_net or src.get("network")
    preset = NETWORKS.get(network or "", {})
    ident = {
        "network": network,
        "validator": cfg.validator or src.get("node") or src.get("validator"),
        "rpc_url": cfg.rpc_url or src.get("rpc_url") or preset.get("rpc_url"),
        "address_manager": cfg.address_manager or src.get("address_manager") or preset.get("address_manager"),
        "staking": cfg.staking or src.get("staking_address") or src.get("staking") or preset.get("staking"),
        "portal_network": preset.get("portal_network") or network,
        "node_version": info.get("version") if in_scope else None,
        "genvm_version": info.get("genvm_version") if in_scope else None,
        "source": "node" if (info and in_scope) else ("cache" if src else "flags/preset"),
        "node_in_scope": in_scope,
    }
    if info and in_scope and info.get("node"):
        ctx.state.data["identity"] = {k: ident[k] for k in ("network", "validator", "rpc_url", "address_manager", "staking")}
    ctx.ident = ident
    if not ident["validator"]:
        raise ConfigError("cannot determine the validator wallet: node unreachable and no cached identity; pass --validator 0x... (and --network)")
    if not ident["rpc_url"]:
        raise ConfigError("cannot determine the RPC URL; pass --rpc-url or --network clarke|bradbury")


# --------------------------------------------------------------------------- checks: local node

def _age_s(iso: str | None, now: float) -> float | None:
    try:
        return now - datetime.fromisoformat(iso.replace("Z", "+00:00")).timestamp()
    except (AttributeError, ValueError):
        return None


def check_node(ctx: Ctx) -> list[Finding]:
    cfg, node, now = ctx.cfg, ctx.node, ctx.now
    out: list[Finding] = []
    if not ctx.ident["node_in_scope"]:
        if node.get("samples") or node.get("health"):
            return [Finding("node.scope", UNKNOWN, f"local node runs a different network than --network {ctx.ident['network']}; node checks skipped")]
        return []
    health, samples = node["health"], node["samples"]
    if health is None and samples is None:
        return [Finding("node.reachable", CRIT, f"ops server {cfg.ops_url} unreachable: {node['errors'][0] if node['errors'] else '?'}",
                        "Check the node service and its logs; the validator is not voting while it is down.")]
    if health is None or samples is None:
        out.append(Finding("node.reachable", WARN, f"ops server partly unreachable: {'; '.join(node['errors'])}", "Check the node's ops/metrics port."))
    else:
        out.append(Finding("node.reachable", OK, f"ops server answers (node {ctx.ident['node_version'] or '?'}, GenVM {ctx.ident['genvm_version'] or '?'})"))
    hold_s = cfg.counter_hold_min * 60

    if health:
        conds = health.get("conditions", {})
        bad = {k: v for k, v in conds.items() if v.get("state") not in ("healthy", "unknown")}
        unknown = sorted(k for k, v in conds.items() if v.get("state") == "unknown")
        ctx.facts["health"] = {k: {"state": v.get("state"), "updated_at": v.get("updated_at")} for k, v in conds.items()}
        if bad:
            lv = worst(CRIT if v["state"] == "unavailable" else WARN for v in bad.values())
            first = next(iter(bad))
            out.append(Finding("node.health", lv, "; ".join(f"{k}={v['state']}" for k, v in bad.items()),
                               bad[first].get("action") or "Inspect /health on the ops port.",
                               detail=" | ".join(f"{k}: {v.get('impact', '')}" for k, v in bad.items())))
        else:
            tail = f"; {len(unknown)} unknown ({', '.join(unknown)})" if unknown else ""
            out.append(Finding("node.health", OK, f"{len(conds)} conditions, none degraded{tail}"))

    llm_cond = (health or {}).get("conditions", {}).get("genvm.llm")
    llm_age = _age_s(llm_cond.get("updated_at"), now) if llm_cond else None
    if llm_age is not None and llm_age > 3600:
        out.append(Finding("node.llm_probe", OK, f"node's own genvm.llm condition says '{llm_cond['state']}' but was last checked {span(llm_age)} ago (startup only); llm.* checks below are live"))

    if samples is None:
        return out

    behind = metric(samples, "genlayer_node_blocks_behind")
    synced = metric(samples, "genlayer_node_synced")
    halted = metric(samples, "genlayer_node_sync_halted")
    ctx.facts.update({"blocks_behind": behind, "synced": synced, "uptime_s": metric(samples, "genlayer_node_uptime_seconds")})
    if halted:
        out.append(Finding("node.sync", CRIT, "sync is halted", "Read the node log for the halt reason and restart the node when safe."))
    elif behind is not None and behind >= cfg.blocks_behind_crit:
        out.append(Finding("node.sync", CRIT, f"{behind:.0f} blocks behind", "Node is far behind; check RPC health and node resources."))
    elif (behind is not None and behind >= cfg.blocks_behind_warn) or synced == 0:
        out.append(Finding("node.sync", WARN, f"not in sync ({behind or 0:.0f} blocks behind)", "Watch it; if it does not shrink, check the RPC and node resources."))
    else:
        out.append(Finding("node.sync", OK, f"in sync ({behind or 0:.0f} blocks behind)"))

    inc, flagged = ctx.state.counter("fees_operator_insufficient_funds",
                                     metric(samples, "genlayer_node_fees_operator_insufficient_funds_total") or 0, now, hold_s)
    blocked = metric(samples, "genlayer_node_prime_blocked_insufficient_funds") or 0
    if flagged or blocked:
        why = "priming is blocked for lack of funds" if blocked else "operator ran out of gas for a duty"
        out.append(Finding("node.funds", CRIT, why, "Fund the operator wallet now (see operator.gas)."))
    else:
        out.append(Finding("node.funds", OK, "no insufficient-funds events"))

    problems = []
    for outcome in ("failed", "reverted"):
        total = metric(samples, "genlayer_node_consensus_submit_total", outcome=outcome) or 0
        inc, flagged = ctx.state.counter(f"submit_{outcome}", total, now, hold_s)
        if flagged:
            problems.append(f"{outcome} duty submissions" + (" (gas still billed)" if outcome == "reverted" else ""))
    if problems:
        out.append(Finding("node.submit", WARN, "; ".join(problems), "Look at the node log around the time of the failures."))
    else:
        ok_total = metric(samples, "genlayer_node_consensus_submit_total", outcome="success") or 0
        out.append(Finding("node.submit", OK, f"no failed/reverted submissions ({ok_total:.0f} succeeded since start)"))

    pipeline = []
    inc, flagged = ctx.state.counter("gas_block_limit_exhausted",
                                     metric(samples, "genlayer_node_gas_block_limit_exhausted_total") or 0, now, hold_s)
    if flagged:
        pipeline.append("gas block limit exhausted")
    stuck = metric(samples, "genlayer_node_transact_stuck_nonce_count") or 0
    gap = metric(samples, "genlayer_node_transact_nonce_gap_size") or 0
    if stuck:
        pipeline.append(f"{stuck:.0f} stuck nonce(s)")
    if gap:
        pipeline.append(f"nonce gap {gap:.0f}")
    if pipeline:
        out.append(Finding("node.tx_pipeline", WARN, "; ".join(pipeline), "Transactions may be stuck; check the node log and operator nonce."))
    else:
        out.append(Finding("node.tx_pipeline", OK, "no stuck nonces or gas-limit hits"))

    disk = metric(samples, "genlayer_node_disk_usage_percent", agg=max)
    if disk is not None:
        ctx.facts["disk_percent"] = disk
        lv = CRIT if disk >= cfg.disk_crit else WARN if disk >= cfg.disk_warn else OK
        out.append(Finding("node.disk", lv, f"disk {disk:.0f}% used", None if lv == OK else "Free disk space or prune old snapshots/logs."))
    return out


# --------------------------------------------------------------------------- checks: chain

def validator_status(view: dict, banned, quarantined, selectable: bool, epoch: int, min_stake: int) -> str:
    """Same rule as the 0xHub explorer: banned > quarantined > banned-until-epoch > active > below-minimum > pending."""
    if banned:
        return "banned"
    if quarantined:
        return "quarantined"
    if view["eBanned"] > epoch:
        return "banned"
    if selectable:
        return "active"
    if view["vStake"] < min_stake:
        return "below-minimum"
    return "pending"


def _paged(rpc: Rpc, staking: str, signature: str, size: int = 100, pages: int = 20) -> list:
    out: list = []
    for p in range(pages):
        page = rpc.read(staking, signature, [BAN_T], (p * size, size))[0]
        out += page
        if len(page) < size:
            break
    return out


def read_chain(rpc: Rpc, ident: dict, operator_hint: str | None, now: float) -> dict:
    """All on-chain reads for one validator (sequential, ~12 calls)."""
    staking = ident["staking"]
    if not staking:
        if not ident.get("address_manager"):
            raise ConfigError("no Staking address and no AddressManager to resolve it from")
        staking = abi_decode(["address"], rpc.eth_call(ident["address_manager"], call_data_string("getAddress(string)", "Staking")))[0]
        if int(staking, 16) == 0:
            raise NetError("AddressManager returned no Staking contract")
        ident["staking"] = staking
    w = ident["validator"]
    epoch = rpc.read(staking, "epoch()", ["uint"])[0]
    min_d = rpc.read(staking, "epochMinDuration()", ["uint"])[0]
    zero_d = rpc.read(staking, "epochZeroMinDuration()", ["uint"])[0]
    cur = rpc.read(staking, "epochEven()" if epoch % 2 == 0 else "epochOdd()", ["uint"] * 11)
    min_stake = rpc.read(staking, "validatorMinStake()", ["uint"])[0]
    selectable = {a.lower() for a in rpc.read(staking, "selectableValidators()", [("arr", "address")])[0]}
    banned = {a.lower(): (until, perm) for a, until, perm in _paged(rpc, staking, "getAllBannedValidators(uint256,uint256)")}
    quar = {a.lower(): (until, perm) for a, until, perm in _paged(rpc, staking, "getAllQuarantinedValidators(uint256,uint256)")}
    v = rpc.read(staking, "validatorView(address)", [VIEW_T], (w,))[0]
    view = dict(zip(("eBanned", "ePrimed", "vStake", "vShares", "dStake", "dShares", "vDeposit", "vWithdrawal", "hasUnclaimedRewards"), v))
    operator = owner = None
    try:
        operator = rpc.read(w, "operator()", ["address"])[0]
        owner = rpc.read(w, "owner()", ["address"])[0]
    except (NetError, ValueError):
        pass  # not a wallet contract (or reverted) - fall back to hint
    operator = operator or operator_hint
    balance = None
    if operator:
        try:
            balance = int(rpc.call("eth_getBalance", [operator, "latest"]), 16)
        except (NetError, ValueError):
            balance = None
    wl = w.lower()
    status = validator_status(view, banned.get(wl), quar.get(wl), wl in selectable, epoch, min_stake)
    start = cur[0]
    duration = zero_d if epoch == 0 else min_d
    return {
        "staking": staking, "epoch": epoch, "epoch_start": start or None, "epoch_min_duration": duration,
        "next_epoch_eta_s": max(0.0, start + duration - now) if start else None,
        "min_stake": min_stake, "view": view, "status": status, "operator": operator, "owner": owner,
        "balance": balance, "banned_until": (banned.get(wl) or quar.get(wl) or (None,))[0],
        "n_selectable": len(selectable), "in_selectable": wl in selectable,
    }


def check_chain(ctx: Ctx) -> list[Finding]:
    cfg, now = ctx.cfg, ctx.now
    try:
        c = read_chain(ctx.rpc, ctx.ident, cfg.operator, now)
    except (NetError, ValueError) as exc:
        return [Finding("chain.read", UNKNOWN, f"cannot read chain via {_host(ctx.ident['rpc_url'])}: {exc}", "Retry later; check --rpc-url.")]
    ctx.facts["chain"] = c
    out: list[Finding] = []
    view, status, min_stake = c["view"], c["status"], c["min_stake"]
    eta = f", next epoch boundary in ~{span(c['next_epoch_eta_s'])} at the earliest" if c["next_epoch_eta_s"] is not None else ""
    base = f"epoch {c['epoch']}{eta}"
    if status in ("banned", "quarantined"):
        until = f" until epoch {c['banned_until']}" if c["banned_until"] else (f" until epoch {view['eBanned']}" if view["eBanned"] else "")
        out.append(Finding("validator.status", CRIT, f"{status}{until} (epoch {c['epoch']})",
                           "Idle strikes or slashing: read the node log for the cause; the validator is excluded until the ban ends."))
    elif status == "below-minimum":
        out.append(Finding("validator.status", CRIT, f"stake {gen(view['vStake'])} is below the minimum {gen(min_stake)}",
                           "Deposit more stake with the owner wallet, otherwise the validator is not selected."))
    elif status == "pending":
        out.append(Finding("validator.status", OK, f"pending activation ({base}); validators activate 2 epochs after the deposit"))
    else:
        out.append(Finding("validator.status", OK, f"active - {base}"))

    buffer = view["vStake"] - min_stake
    ctx.facts.update({"stake_wei": view["vStake"], "min_stake_wei": min_stake, "buffer_wei": buffer})
    thin = view["vStake"] < min_stake * cfg.buffer_warn_ratio
    if status != "below-minimum":
        if thin:
            out.append(Finding("validator.stake_buffer", WARN,
                               f"stake {gen(view['vStake'])} leaves {gen(buffer)} above the minimum {gen(min_stake)}; one idleness slash (1%) drops you below it",
                               "Top up the stake by a few percent so a single slash does not deactivate the validator."))
        else:
            out.append(Finding("validator.stake_buffer", OK, f"stake {gen(view['vStake'])}, buffer {gen(buffer)} over minimum {gen(min_stake)}"))

    out.append(operator_gas_finding(ctx, c))
    return out


def operator_gas_finding(ctx: Ctx, c: dict) -> Finding:
    cfg, now = ctx.cfg, ctx.now
    op, bal = c["operator"], c["balance"]
    if not op or bal is None:
        return Finding("operator.gas", UNKNOWN, "operator address or balance not readable", "Pass --operator 0x... if the wallet contract hides it.")
    gas_total = metric(ctx.node["samples"], "genlayer_node_gas_spent_wei_total") if ctx.node.get("samples") else None
    ctx.state.add_sample(now, bal, gas_total)
    rate, method = burn_rate(ctx.state.data["samples"], now)
    runway = bal / rate if rate else None
    ctx.facts.update({"operator": op, "balance_wei": bal, "burn_wei_per_h": rate, "runway_h": runway, "burn_method": method})
    fund = f"genlayer account send {op} 50gen --account owner"
    crit_wei = int(cfg.crit_balance_gen * WEI)
    tail = f", runway {hours(runway)} at {gen(int(rate), 5)}/h" if runway is not None else (", no spend observed" if rate == 0 else ", runway n/a yet (collecting samples)")
    summary = f"operator {short(op)} balance {gen(bal)}{tail}"
    if bal < crit_wei or (runway is not None and runway < cfg.runway_crit_h):
        return Finding("operator.gas", CRIT, summary, f"Fund it now: {fund}", data={"balance_wei": bal, "runway_h": runway})
    if runway is not None and runway < cfg.runway_warn_h:
        return Finding("operator.gas", WARN, summary, f"Plan a top-up: {fund}", data={"balance_wei": bal, "runway_h": runway})
    return Finding("operator.gas", OK, summary, data={"balance_wei": bal, "runway_h": runway})


# --------------------------------------------------------------------------- checks: portal

def check_portal(ctx: Ctx) -> list[Finding]:
    url = ctx.cfg.portal_url or PORTAL_URL.format(network=ctx.ident["portal_network"] or "")
    try:
        status, body = ctx.net.request("GET", url, timeout=20)
    except NetError as exc:
        return [Finding("portal.link", UNKNOWN, f"portal unreachable: {exc}")]
    if status != 200 or not isinstance(body, dict) or "wallets" not in body:
        return [Finding("portal.link", UNKNOWN, f"portal answered HTTP {status} without a wallets list")]
    me = next((w for w in body["wallets"] if str(w.get("address", "")).lower() == ctx.ident["validator"].lower()), None)
    net = ctx.ident["portal_network"]
    if not me:
        ctx.facts["portal"] = {"listed": False}
        return [Finding("portal.link", WARN, f"wallet not listed in the portal ({net}: {len(body['wallets'])} wallets)",
                        "Link the validator in the GenLayer portal (validator profile -> add operator wallet).")]
    user = (me.get("operator_user") or {}).get("name")
    chain_op = (ctx.facts.get("chain") or {}).get("operator")
    portal_op = me.get("operator_address")
    ctx.facts["portal"] = {"listed": True, "linked": bool(user), "status": me.get("status"), "user": user, "moniker": me.get("moniker")}
    if not user:
        return [Finding("portal.link", WARN, f"listed (portal status {me.get('status')}) but not linked to a portal user",
                        "Connect your portal account to the validator's operator wallet.")]
    if chain_op and portal_op and chain_op.lower() != portal_op.lower():
        return [Finding("portal.link", WARN, f"portal operator {short(portal_op)} differs from on-chain operator {short(chain_op)}",
                        "Re-link the validator in the portal after changing the operator.")]
    chain_status = (ctx.facts.get("chain") or {}).get("status")
    note = ""
    if chain_status == "active" and me.get("status") != "active":
        note = " (chain says active, portal has not caught up yet)"
    return [Finding("portal.link", OK, f"listed and linked to {user!r}, portal status {me.get('status')}{note}")]


# --------------------------------------------------------------------------- checks: LLM chain

def detect_node_dir(proc: str = "/proc") -> str | None:
    """Install dir of a running genlayernode (<dir>/bin/genlayernode), or None."""
    for exe in glob.glob(os.path.join(proc, "[0-9]*", "exe")):
        try:
            target = os.readlink(exe)
        except OSError:
            continue
        if os.path.basename(target) == "genlayernode" and os.path.basename(os.path.dirname(target)) == "bin":
            return os.path.dirname(os.path.dirname(target))
    return None


def find_llm_config(node_dir: str | None, genvm_version: str | None = None) -> str | None:
    if not node_dir:
        return None
    base = os.path.join(os.path.expanduser(node_dir), "opt", "genvm")
    if genvm_version:
        exact = os.path.join(base, genvm_version, "config", "genvm-module-llm.yaml")
        if os.path.isfile(exact):
            return exact
    hits = sorted(glob.glob(os.path.join(base, "*", "config", "genvm-module-llm.yaml")))
    return hits[-1] if hits else None


def _key_value(key_ref: Any, env: dict) -> str | None:
    name, present = _key_status(key_ref, env)
    if name:
        return env.get(name) or None
    return key_ref if present else None


def _key_status(key_ref: Any, env: dict) -> tuple[str | None, bool]:
    if not isinstance(key_ref, str) or not key_ref.strip():
        return None, False
    m = re.fullmatch(r"\$\{ENV\[([A-Za-z0-9_]+)\]\}", key_ref.strip())
    if m:
        return m.group(1), bool(env.get(m.group(1)))
    return None, True  # literal key in the file


def resolve_chains(doc: dict, env: dict) -> dict:
    """Reproduce genvm-llm-greybox.lua buildChainsFromMeta + the node's backend filtering.

    A model enters a chain when it has meta.greybox.<chain>; lower number is tried first.  Backends
    that are enabled:false or whose ${ENV[...]} key is unset are dropped by the node at start
    ("backends left after filter" in the node log), so their entries are listed as skipped."""
    chains: dict[str, list[dict]] = {"text": [], "image": []}
    backends = (doc or {}).get("backends") or {}
    for bname, b in backends.items():
        b = b or {}
        key_env, key_ok = _key_status(b.get("key"), env)
        for mname, m in (b.get("models") or {}).items():
            m = m or {}
            gb = (m.get("meta") or {}).get("greybox")
            if not isinstance(gb, dict):
                continue
            skipped = None
            if b.get("enabled", True) is False:
                skipped = "backend enabled: false"
            elif not key_ok:
                skipped = f"no key ({key_env} is not set)"
            elif m.get("enabled", True) is False:
                skipped = "model enabled: false"
            for chain, prio in gb.items():
                if chain in chains:
                    chains[chain].append({
                        "backend": bname, "model": mname, "priority": prio, "provider": b.get("provider"),
                        "host": b.get("host"), "key_env": key_env, "key_present": key_ok, "skipped": skipped,
                        "listed": None, "probe": None, "alive": None,
                    })
    notes = []
    for cname, entries in chains.items():
        entries.sort(key=lambda e: e["priority"])
        eff = [e["priority"] for e in entries if not e["skipped"]]
        if len(eff) != len(set(eff)):
            notes.append(f"{cname} chain has equal priorities; the Lua sort is not stable, so their order is undefined")
    return {"chains": chains, "notes": notes}


def _list_models(net, host: str, key: str | None, timeout: float) -> set[str] | None:
    headers = {"Authorization": f"Bearer {key}"} if key else {}
    try:
        status, body = net.request("GET", host.rstrip("/") + "/v1/models", headers=headers, timeout=timeout)
    except NetError:
        return None
    if status == 200 and isinstance(body, dict) and isinstance(body.get("data"), list):
        return {m.get("id") for m in body["data"] if isinstance(m, dict)}
    return None


def _probe(net, host: str, key: str | None, model: str, timeout: float, sleep: Callable[[float], None] = time.sleep) -> str:
    """One 1-token completion.  Returns 'ok', 'fail: ...' (model/key/credit problem) or
    'transient: ...' (429/5xx/network - inconclusive, retried once)."""
    headers = {"Authorization": f"Bearer {key}"} if key else {}
    body = {"model": model, "messages": [{"role": "user", "content": "ping"}], "max_tokens": 16}
    names = {401: "key rejected", 402: "out of credits", 403: "forbidden", 404: "model not found", 429: "rate limited"}
    result = ""
    for attempt in range(2):
        try:
            status, resp = net.request("POST", host.rstrip("/") + "/v1/chat/completions", headers=headers, json_body=body, timeout=timeout)
        except NetError as exc:
            result = f"transient: {exc}"
        else:
            if status == 200:
                return "ok"
            detail = ""
            if isinstance(resp, dict):
                e = resp.get("error")
                detail = str(e.get("message", e) if isinstance(e, dict) else e)[:80]
            kind = "transient" if status == 429 or status >= 500 else "fail"
            result = f"{kind}: HTTP {status} {names.get(status, '')} {detail}".replace("  ", " ").strip()
        if not result.startswith("transient") or attempt:
            break
        sleep(2.0)
    return result


def openrouter_key_info(net, host: str, key: str, timeout: float) -> dict | None:
    """GET {host}/v1/key -> {'remaining','limit','usage','usage_daily','usage_weekly','status'} (USD)."""
    try:
        status, body = net.request("GET", host.rstrip("/") + "/v1/key", headers={"Authorization": f"Bearer {key}"}, timeout=timeout)
    except NetError as exc:
        return {"error": str(exc)}
    if status in (401, 403):
        return {"error": f"key rejected (HTTP {status})", "rejected": True}
    d = body.get("data") if isinstance(body, dict) else None
    if status != 200 or not isinstance(d, dict):
        return {"error": f"HTTP {status}"}
    info = {k: d.get(k) for k in ("limit", "limit_remaining", "usage", "usage_daily", "usage_weekly", "usage_monthly", "is_free_tier")}
    remaining = d.get("limit_remaining")
    if remaining is None and d.get("limit") is None:
        # no per-key cap: the account balance lives behind /v1/credits
        try:
            cs, cb = net.request("GET", host.rstrip("/") + "/v1/credits", headers={"Authorization": f"Bearer {key}"}, timeout=timeout)
            cd = cb.get("data") if isinstance(cb, dict) else None
            if cs == 200 and isinstance(cd, dict) and cd.get("total_credits") is not None:
                remaining = float(cd["total_credits"]) - float(cd.get("total_usage") or 0)
                info["source"] = "account credits"
        except (NetError, ValueError, TypeError):
            pass
    else:
        info["source"] = "key limit"
    info["remaining"] = remaining
    return info


def inspect_llm(ctx: Ctx, probe: bool) -> dict:
    cfg = ctx.cfg
    path = cfg.llm_config or find_llm_config(cfg.node_dir, (getattr(ctx, "ident", None) or {}).get("genvm_version"))
    if not path:
        raise ConfigError("LLM config not found: pass --llm-config FILE or --node-dir DIR")
    with open(os.path.expanduser(path), encoding="utf-8") as fh:
        doc = load_yaml(fh.read())
    env = dict(ctx.env)
    env.update(load_env_files(cfg.env_files) if cfg.env_files else {})
    res = resolve_chains(doc, env)
    res["config_path"] = path
    keys = {name: _key_value((b or {}).get("key"), env) for name, b in ((doc or {}).get("backends") or {}).items()}
    listings: dict[str, set | None] = {}
    res["credits"] = None
    for entries in res["chains"].values():
        for e in entries:
            if e["skipped"]:
                continue
            if e["backend"] not in listings:
                listings[e["backend"]] = _list_models(ctx.net, e["host"], keys.get(e["backend"]), cfg.http_timeout)
            ids = listings[e["backend"]]
            e["listed"] = None if ids is None else e["model"] in ids
            if probe and e["listed"] is not False:
                e["probe"] = _probe(ctx.net, e["host"], keys.get(e["backend"]), e["model"], cfg.http_timeout * 2, ctx.sleep)
            if e["listed"] is False:
                e["alive"] = False
            elif e["probe"] is not None:
                e["alive"] = True if e["probe"] == "ok" else None if e["probe"].startswith("transient") else False
            else:
                e["alive"] = True if e["listed"] else None
    for name, b in ((doc or {}).get("backends") or {}).items():
        used = any(e["backend"] == name and not e["skipped"] for ch in res["chains"].values() for e in ch)
        if used and "openrouter.ai" in str(b.get("host")) and keys.get(name):
            res["credits"] = {"backend": name, **(openrouter_key_info(ctx.net, b["host"], keys[name], cfg.http_timeout) or {})}
    res["first_working"] = {c: next((f"{e['backend']}/{e['model']}" for e in es if not e["skipped"] and e["alive"] is not False), None)
                            for c, es in res["chains"].items()}
    return res


def check_llm(ctx: Ctx, probe: bool = False) -> list[Finding]:
    try:
        res = inspect_llm(ctx, probe)
    except ConfigError as exc:
        return [Finding("llm.config", UNKNOWN, str(exc))]
    except (OSError, ValueError) as exc:
        return [Finding("llm.config", UNKNOWN, f"cannot read LLM config: {exc}")]
    return llm_findings(ctx, res, probe)


def llm_findings(ctx: Ctx, res: dict, probe: bool) -> list[Finding]:
    cfg = ctx.cfg
    ctx.facts["llm"] = res
    out: list[Finding] = []
    for cname in ("text", "image"):
        entries = [e for e in res["chains"][cname] if not e["skipped"]]
        dead = [e for e in entries if e["alive"] is False]
        alive = [e for e in entries if e["alive"] is not False]
        ctx.facts.setdefault("llm_counts", {})[cname] = {"total": len(entries), "alive": len(alive)}
        label = ", ".join(f"{e['backend']}/{e['model']}" + (f" [{e['probe']}]" if e["probe"] not in (None, "ok") else " [not on the provider's model list]" if e["listed"] is False else "") for e in dead)
        if not entries:
            lv = CRIT if cname == "text" else WARN
            out.append(Finding(f"llm.{cname}_chain", lv, f"no usable {cname} model: every chain entry is skipped",
                               "Set a provider key in the node's .env and restart the node."))
        elif not alive:
            lv = CRIT if cname == "text" else WARN
            out.append(Finding(f"llm.{cname}_chain", lv, f"all {len(entries)} {cname} models are dead: {label}",
                               "The node will vote Timeout (penalized). Replace the models in genvm-module-llm.yaml and restart the LLM module."))
        elif dead:
            out.append(Finding(f"llm.{cname}_chain", WARN, f"{len(dead)} of {len(entries)} {cname} models dead: {label}",
                               "Replace it in genvm-module-llm.yaml (check the provider's model list for the successor) and restart the LLM module."))
        else:
            unverified = sum(1 for e in entries if e["alive"] is None)
            how = "probed" if probe else "listed by the provider"
            extra = f", {unverified} not verifiable" if unverified else ""
            out.append(Finding(f"llm.{cname}_chain", OK, f"{len(alive)} of {len(entries)} {cname} models alive ({how}{extra}); first working: {res['first_working'][cname]}"))
    text_backends = {e["backend"] for e in res["chains"]["text"] if not e["skipped"]}
    skipped_b = sorted({e["backend"] for ch in res["chains"].values() for e in ch if e["skipped"]})
    if len(text_backends) < 2:
        out.append(Finding("llm.redundancy", WARN,
                           f"all text models come from one provider ({', '.join(sorted(text_backends)) or 'none'}): one outage or empty balance exhausts the chain",
                           "Add a second provider key (e.g. UNHARDCODED_API_KEY, HEURISTKEY, IOINTELLIGENCEKEY) to the node's .env and restart the node.",
                           detail=f"backends without a key/disabled: {', '.join(skipped_b)}" if skipped_b else None))
    else:
        out.append(Finding("llm.redundancy", OK, f"{len(text_backends)} providers in the text chain: {', '.join(sorted(text_backends))}"))
    cr = res.get("credits")
    if cr is not None:
        out.append(credits_finding(cfg, cr))
        ctx.facts["llm_credits_usd"] = cr.get("remaining")
    return out


def credits_finding(cfg, cr: dict) -> Finding:
    if cr.get("rejected"):
        return Finding("llm.credits", CRIT, f"{cr['backend']} key rejected by the provider", "Create a new key and put it in the node's .env, then restart the node.")
    if cr.get("error"):
        return Finding("llm.credits", UNKNOWN, f"{cr['backend']} key info unavailable: {cr['error']}")
    rem = cr.get("remaining")
    weekly = cr.get("usage_weekly")
    per_day = (weekly / 7) if weekly else None
    days = (rem / per_day) if (rem is not None and per_day) else None
    usage = f", spent ${cr['usage_daily']:.2f} today / ${weekly:.2f} this week" if cr.get("usage_daily") is not None and weekly is not None else ""
    if rem is None:
        return Finding("llm.credits", UNKNOWN, f"{cr['backend']}: balance not visible with this key (no per-key limit){usage}")
    summary = f"{cr['backend']} balance ${rem:.2f}" + (f", ~{days:.0f} days at recent spend" if days is not None else "") + usage
    if rem <= 0:
        return Finding("llm.credits", CRIT, summary, "Add credits at openrouter.ai now; with 0 balance every LLM call fails and the node votes Timeout.")
    if rem < cfg.credits_warn_usd or (days is not None and days < cfg.credits_warn_days):
        return Finding("llm.credits", WARN, summary, "Top up credits at openrouter.ai.")
    return Finding("llm.credits", OK, summary)


# --------------------------------------------------------------------------- orchestration

@dataclass
class Report:
    findings: list[Finding]
    facts: dict
    ident: dict

    def as_dict(self) -> dict:
        return {"network": self.ident.get("network"), "validator": self.ident.get("validator"),
                "overall": worst(f.level for f in self.findings),
                "findings": [f.as_dict() for f in self.findings], "facts": self.facts}


def safely(findings: list[Finding], check_id: str, fn: Callable[[], list[Finding]]) -> None:
    try:
        findings.extend(fn())
    except ConfigError:
        raise
    except Exception as exc:  # a broken check must not take down the others
        findings.append(Finding(check_id, UNKNOWN, f"check failed: {type(exc).__name__}: {exc}"))


def run_checks(ctx: Ctx, *, node: bool = True, chain: bool = True, llm: bool = True, portal: bool = True, probe: bool = False) -> Report:
    if node:
        fetch_node(ctx)
    resolve_identity(ctx)
    findings: list[Finding] = []
    if node:
        safely(findings, "node", lambda: check_node(ctx))
    if chain:
        safely(findings, "chain", lambda: check_chain(ctx))
    if portal:
        safely(findings, "portal.link", lambda: check_portal(ctx))
    if llm:
        safely(findings, "llm", lambda: check_llm(ctx, probe))
    err = ctx.state.save()
    if err:
        findings.append(Finding("state.file", WARN, err, "Make the state directory writable (burn rate and alert dedupe need it)."))
    ctx.facts["network"] = ctx.ident["network"]
    ctx.facts["validator"] = ctx.ident["validator"]
    return Report(findings, ctx.facts, ctx.ident)


# --------------------------------------------------------------------------- alerting

def plan_alerts(findings: list[Finding], alerts: dict, now: float, renotify_s: float) -> tuple[list[dict], dict]:
    """Compare findings with the stored alert state; return (events, new alert state).

    NEW (OK -> WARN/CRIT), ESCALATED (WARN -> CRIT), IMPROVED (CRIT -> WARN), RECOVERED (-> OK),
    REMINDER (CRIT unresolved for renotify_s).  UNKNOWN leaves the stored state untouched."""
    new = {k: dict(v) for k, v in alerts.items()}
    events = []
    for f in findings:
        if f.level == UNKNOWN:
            continue
        prev = new.get(f.id)
        pl = prev["level"] if prev else OK
        base = {"id": f.id, "level": f.level, "prev": pl, "summary": f.summary, "action": f.action}
        if f.level == OK:
            if prev:
                events.append({**base, "kind": "RECOVERED"})
                del new[f.id]
            continue
        if not prev:
            events.append({**base, "kind": "NEW"})
            new[f.id] = {"level": f.level, "since": now, "notified": now}
        elif _RANK[f.level] > _RANK[pl]:
            events.append({**base, "kind": "ESCALATED"})
            new[f.id] = {"level": f.level, "since": prev["since"], "notified": now}
        elif _RANK[f.level] < _RANK[pl]:
            events.append({**base, "kind": "IMPROVED"})
            new[f.id] = {"level": f.level, "since": prev["since"], "notified": now}
        elif f.level == CRIT and now - prev["notified"] >= renotify_s:
            events.append({**base, "kind": "REMINDER", "open_s": now - prev["since"]})
            new[f.id]["notified"] = now
    return events, new


def format_alert(events: list[dict], ident: dict, moniker: str | None = None) -> str:
    lines = [f"[glguard] {ident.get('network')} {short(ident.get('validator'))}" + (f" ({moniker})" if moniker else "")]
    for e in events:
        kind = e["kind"]
        if kind == "RECOVERED":
            head = f"RECOVERED {e['id']} (was {e['prev']})"
        elif kind == "NEW":
            head = f"{e['level']} {e['id']}"
        elif kind == "REMINDER":
            head = f"STILL {e['level']} ({span(e.get('open_s', 0))}) {e['id']}"
        else:
            head = f"{kind} {e['prev']}->{e['level']} {e['id']}"
        lines.append(f"{head}: {e['summary']}")
        if e.get("action"):
            lines.append(f"  -> {e['action']}")
    return "\n".join(lines)


def redact(text: str, secrets: list[str | None]) -> str:
    for s in secrets:
        if s:
            text = text.replace(s, "***")
    return text


def send_alerts(net, cfg, text: str, payload: dict, dry_run: bool = False, out=None) -> list[tuple[str, bool, str]]:
    """Send to every configured sink.  Returns [(sink, ok, note)]."""
    out = out or sys.stdout
    sinks = []
    if cfg.tg_token and cfg.tg_chat:
        sinks.append(("telegram", f"https://api.telegram.org/bot{cfg.tg_token}/sendMessage", {"chat_id": cfg.tg_chat, "text": text[:4000], "disable_web_page_preview": True}))
    if cfg.discord_webhook:
        sinks.append(("discord", cfg.discord_webhook, {"content": text[:1900]}))
    if cfg.webhook_url:
        sinks.append(("webhook", cfg.webhook_url, {**payload, "text": text}))
    if dry_run:
        print(f"--- alert dry run (would send to: {', '.join(s[0] for s in sinks) or 'no sink configured'}) ---\n{text}\n---", file=out)
        return [(s[0], True, "dry-run") for s in sinks] or [("dry-run", True, "")]
    results = []
    secrets = [cfg.tg_token, cfg.discord_webhook, cfg.webhook_url]
    for name, url, body in sinks:
        try:
            status, resp = net.request("POST", url, json_body=body, timeout=15)
            results.append((name, 200 <= status < 300, f"HTTP {status}"))
        except NetError as exc:
            results.append((name, False, redact(str(exc), secrets)))
    return results


def dispatch_alerts(ctx: Ctx, report: Report, dry_run: bool = False, out=None, echo: bool = False) -> tuple[list[dict], list[str]]:
    """Plan events, send them, commit dedupe state only when at least one sink took them."""
    cfg = ctx.cfg
    events, new_alerts = plan_alerts(report.findings, ctx.state.data["alerts"], ctx.now, cfg.renotify_hours * 3600)
    problems: list[str] = []
    if not events:
        return events, problems
    moniker = (report.facts.get("portal") or {}).get("moniker")
    text = format_alert(events, report.ident, moniker)
    payload = {"network": report.ident.get("network"), "validator": report.ident.get("validator"), "events": events}
    if echo and not dry_run:
        print(text, file=out)
    results = send_alerts(ctx.net, cfg, text, payload, dry_run, out)
    for name, ok, note in results:
        if not ok:
            problems.append(f"alert sink {name} failed: {note}")
    if dry_run:
        return events, problems
    if not any(s[0] != "dry-run" for s in results) and not echo:
        problems.append("no alert sink configured (set GLGUARD_TG_TOKEN+GLGUARD_TG_CHAT, GLGUARD_DISCORD_WEBHOOK or GLGUARD_WEBHOOK_URL)")
        return events, problems
    if echo or any(ok for _, ok, _ in results):
        ctx.state.data["alerts"] = new_alerts
        err = ctx.state.save()
        if err:
            problems.append(err)
    return events, problems


# --------------------------------------------------------------------------- Prometheus textfile

def prom_text(report: Report, now: float) -> str:
    net = report.ident.get("network") or ""
    base = f'network="{net}"'
    f = report.facts
    lines: list[str] = []

    def emit(name: str, value, help_: str, extra: str = "", typ: str = "gauge") -> None:
        if value is None:
            return
        if not any(l.startswith(f"# TYPE {name} ") for l in lines):
            lines.append(f"# HELP {name} {help_}")
            lines.append(f"# TYPE {name} {typ}")
        lines.append(f"{name}{{{base}{extra}}} {value:.10g}")

    for fd in report.findings:
        state = {OK: 0, WARN: 1, CRIT: 2, UNKNOWN: -1}[fd.level]
        emit("glguard_check_state", state, "Check state: 0 ok, 1 warn, 2 crit, -1 unknown", f',check="{fd.id}"')
    emit("glguard_last_run_timestamp_seconds", now, "Unix time of the last glguard run")
    emit("glguard_operator_balance_gen", f["balance_wei"] / WEI if f.get("balance_wei") is not None else None, "Operator wallet balance in GEN")
    emit("glguard_operator_burn_gen_per_hour", f["burn_wei_per_h"] / WEI if f.get("burn_wei_per_h") is not None else None, "Operator gas burn rate over 24h")
    emit("glguard_operator_runway_hours", f.get("runway_h"), "Hours until the operator balance reaches zero at the current burn rate")
    emit("glguard_stake_gen", f["stake_wei"] / WEI if f.get("stake_wei") is not None else None, "Validator self stake in GEN")
    emit("glguard_stake_buffer_gen", f["buffer_wei"] / WEI if f.get("buffer_wei") is not None else None, "Self stake above the minimum, in GEN")
    c = f.get("chain") or {}
    emit("glguard_epoch", c.get("epoch"), "Current epoch")
    emit("glguard_next_epoch_eta_seconds", c.get("next_epoch_eta_s"), "Seconds until the earliest next epoch boundary")
    emit("glguard_validator_active", (1 if c.get("status") == "active" else 0) if c else None, "1 when the validator is in the selectable set")
    for chain, n in (f.get("llm_counts") or {}).items():
        emit("glguard_llm_chain_models", n["total"], "Models in the effective LLM chain", f',chain="{chain}"')
        emit("glguard_llm_chain_alive_models", n["alive"], "Chain models not known to be dead", f',chain="{chain}"')
    emit("glguard_llm_credits_usd", f.get("llm_credits_usd"), "Remaining provider credits in USD")
    p = f.get("portal")
    emit("glguard_portal_linked", (1 if p.get("linked") else 0) if p else None, "1 when the wallet is listed and linked in the portal")
    return "\n".join(lines) + "\n"


def write_textfile(path: str, report: Report, now: float) -> None:
    _atomic_write(path, prom_text(report, now), mode=0o644)


# --------------------------------------------------------------------------- rendering

_COLORS = {OK: "32", WARN: "33", CRIT: "31;1", UNKNOWN: "36"}


def render_findings(findings: list[Finding], color: bool, verbose: bool = False) -> str:
    lines = []
    for f in findings:
        tag = f"{f.level:<7}"
        if color:
            tag = f"\033[{_COLORS[f.level]}m{tag}\033[0m"
        lines.append(f"{tag} {f.id:<22} {f.summary}")
        if f.action and f.level != OK:
            lines.append(f"{'':8} {'':<22} -> {f.action}")
        if verbose and f.detail:
            lines.append(f"{'':8} {'':<22}    {f.detail}")
    return "\n".join(lines)


def render_llm(res: dict) -> str:
    lines = [f"LLM config: {res['config_path']}"]
    for cname in ("text", "image"):
        lines.append(f"\n{cname.upper()} chain (tried in this order; lower priority number first)")
        for e in res["chains"][cname]:
            name = f"{e['backend']}/{e['model']}"
            if e["skipped"]:
                lines.append(f"   p{e['priority']:<3} {name:<58} SKIPPED  {e['skipped']}")
                continue
            listed = {True: "listed", False: "NOT LISTED", None: "listing n/a"}[e["listed"]]
            verdict = {True: "alive", False: "DEAD", None: "unverified"}[e["alive"]]
            probe = f"  probe: {e['probe']}" if e["probe"] else ""
            lines.append(f"   p{e['priority']:<3} {name:<58} {verdict:<10} key ok, {listed}{probe}")
        lines.append(f"   first working: {res['first_working'][cname]}")
    for n in res["notes"]:
        lines.append(f"note: {n}")
    cr = res.get("credits")
    if cr:
        lines.append(f"\n{cr['backend']} key: " + (cr.get("error") or f"remaining {cr.get('remaining')} USD (source: {cr.get('source')}), usage today {cr.get('usage_daily')}, week {cr.get('usage_weekly')}"))
    return "\n".join(lines)


def render_status(report: Report, now: float) -> str:
    f, ident = report.facts, report.ident
    c = f.get("chain") or {}
    v = c.get("view") or {}
    p = f.get("portal")
    lines = [f"GenLayer validator {ident['validator']}  [{ident['network']}]"]
    if not c:
        lines.append("  chain data unavailable: " + "; ".join(x.summary for x in report.findings if x.id.startswith("chain")))
    else:
        eta = f"  (next epoch boundary in ~{span(c['next_epoch_eta_s'])} at the earliest)" if c.get("next_epoch_eta_s") is not None else ""
        lines.append(f"  status    : {c['status']}{' (in selectable set)' if c['in_selectable'] else ''}")
        if c["status"] == "pending":
            lines.append("  activation: validators activate 2 epochs after the deposit; check again after epoch boundaries")
        lines.append(f"  epoch     : {c['epoch']}{eta}")
        lines.append(f"  stake     : {gen(v['vStake'])}  (minimum {gen(c['min_stake'])}, buffer {gen(f['buffer_wei'])}; pending deposit {gen(v['vDeposit'])})")
        lines.append(f"  operator  : {c['operator']}  balance {gen(c['balance'])}")
        gas = next((x for x in report.findings if x.id == "operator.gas"), None)
        if gas:
            lines.append(f"  gas       : {gas.level} - runway {hours(f.get('runway_h'))}, burn {gen(int(f['burn_wei_per_h']), 5) + '/h' if f.get('burn_wei_per_h') is not None else 'n/a (collecting samples)'}")
        lines.append(f"  owner     : {c['owner']}")
    if p is not None:
        lines.append("  portal    : " + (f"listed, linked to {p['user']!r}, status {p['status']}" if p.get("linked") else "listed, NOT linked" if p.get("listed") else "NOT listed"))
    else:
        lines.append("  portal    : unknown")
    node = next((x for x in report.findings if x.id == "node.sync"), None)
    if node:
        lines.append(f"  node      : {ident['node_version']} / GenVM {ident['genvm_version']}, {node.summary}")
    return "\n".join(lines)


# --------------------------------------------------------------------------- CLI

def common_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(add_help=False)
    g = p.add_argument_group("common options")
    g.add_argument("--config", help="config file (.toml or INI with a [glguard] section)")
    g.add_argument("--node-dir", dest="node_dir", help="node install dir (finds .env and the GenVM LLM config)")
    g.add_argument("--env-file", action="append", help="env file with provider keys (repeatable; parsed, never sourced)")
    g.add_argument("--network", choices=sorted(NETWORKS), help="network preset (default: discovered from the node)")
    g.add_argument("--ops-url", dest="ops_url", help="node ops server (default http://127.0.0.1:9153)")
    g.add_argument("--rpc-url", dest="rpc_url")
    g.add_argument("--validator", help="validator wallet address (default: discovered from the node)")
    g.add_argument("--operator", help="operator address (default: wallet.operator())")
    g.add_argument("--staking", help="Staking contract (default: node info / preset / AddressManager)")
    g.add_argument("--llm-config", dest="llm_config", help="genvm-module-llm.yaml (default: found under --node-dir)")
    g.add_argument("--state-file", dest="state_file")
    g.add_argument("--no-node", action="store_true", help="skip the local node checks (validator runs elsewhere)")
    g.add_argument("--no-color", action="store_true")
    return p


def build_parser() -> argparse.ArgumentParser:
    common = common_parser()
    ap = argparse.ArgumentParser(prog="glguard", description="GenLayer validator guard: LLM chain, stake, gas runway, portal link.")
    ap.add_argument("--version", action="version", version=f"glguard {VERSION}")
    sub = ap.add_subparsers(dest="cmd", required=True)

    def add_alert_flags(p):
        p.add_argument("--alert", action="store_true", help="send state-change alerts to the configured sinks")
        p.add_argument("--alert-dry-run", action="store_true", help="print the alert that would be sent; do not send, do not update dedupe state")
        p.add_argument("--textfile", help="write Prometheus metrics to this .prom file (atomic)")
        p.add_argument("--renotify-hours", dest="renotify_hours", type=float, help="re-alert unresolved CRIT every N hours (default 6)")

    c = sub.add_parser("check", parents=[common], help="run all checks once")
    c.add_argument("--json", action="store_true")
    c.add_argument("--probe", action="store_true", help="real 1-token completion per chain model (costs fractions of a cent)")
    c.add_argument("--no-llm", action="store_true")
    c.add_argument("--no-portal", action="store_true")
    c.add_argument("-v", "--verbose", action="store_true")
    add_alert_flags(c)
    l = sub.add_parser("llm", parents=[common], help="effective LLM chains and their health")
    l.add_argument("--probe", action="store_true")
    l.add_argument("--json", action="store_true")
    sub.add_parser("status", parents=[common], help="short validator summary").add_argument("--json", action="store_true")
    w = sub.add_parser("watch", parents=[common], help="loop; alerts on state changes only")
    w.add_argument("--interval", type=float, default=300.0)
    w.add_argument("--probe", action="store_true")
    w.add_argument("--no-llm", action="store_true")
    w.add_argument("--no-portal", action="store_true")
    add_alert_flags(w)
    return ap


def make_ctx(args: argparse.Namespace, net=None, now: float | None = None, environ: dict | None = None) -> Ctx:
    cfg = build_cfg(args, environ)
    return Ctx(cfg=cfg, net=net or Net(cfg.http_timeout), state=State(cfg.state_file),
               now=now if now is not None else time.time(), env=dict(os.environ if environ is None else environ))


def _color(args, stream) -> bool:
    return not args.no_color and not os.environ.get("NO_COLOR") and hasattr(stream, "isatty") and stream.isatty()


def cmd_check(args, net=None, now=None, out=None, err=None, environ=None) -> int:
    out, err = out or sys.stdout, err or sys.stderr
    ctx = make_ctx(args, net, now, environ)
    report = run_checks(ctx, node=not args.no_node, llm=not args.no_llm, portal=not args.no_portal, probe=args.probe)
    code = exit_code(report.findings)
    if args.textfile:
        write_textfile(args.textfile, report, ctx.now)
    if args.alert or args.alert_dry_run:
        _, problems = dispatch_alerts(ctx, report, dry_run=args.alert_dry_run and not args.alert, out=out)
        for pr in problems:
            print(f"glguard: {pr}", file=err)
        if problems:
            code = 3
    if args.json:
        print(json.dumps(report.as_dict(), indent=2, default=str), file=out)
    else:
        print(f"glguard {VERSION}  {report.ident['network']}  {report.ident['validator']}\n", file=out)
        print(render_findings(report.findings, _color(args, out), args.verbose), file=out)
    return code


def cmd_llm(args, net=None, now=None, out=None, err=None, environ=None) -> int:
    out, err = out or sys.stdout, err or sys.stderr
    ctx = make_ctx(args, net, now, environ)
    res = inspect_llm(ctx, args.probe)
    findings = llm_findings(ctx, res, args.probe)
    if args.json:
        print(json.dumps({"llm": res, "findings": [f.as_dict() for f in findings]}, indent=2, default=str), file=out)
    else:
        print(render_llm(res), file=out)
        print("", file=out)
        print(render_findings(findings, _color(args, out)), file=out)
    return exit_code(findings)


def cmd_status(args, net=None, now=None, out=None, err=None, environ=None) -> int:
    out, err = out or sys.stdout, err or sys.stderr
    ctx = make_ctx(args, net, now, environ)
    report = run_checks(ctx, node=not args.no_node, llm=False)
    if args.json:
        print(json.dumps(report.as_dict(), indent=2, default=str), file=out)
    else:
        print(render_status(report, ctx.now), file=out)
    return 0


def cmd_watch(args, net=None, out=None, err=None, environ=None, sleep=time.sleep, max_loops=None) -> int:
    out, err = out or sys.stdout, err or sys.stderr
    loops = 0
    while True:
        try:
            ctx = make_ctx(args, net, None, environ)
            report = run_checks(ctx, node=not args.no_node, llm=not args.no_llm, portal=not args.no_portal, probe=args.probe)
            if args.textfile:
                write_textfile(args.textfile, report, ctx.now)
            events, problems = dispatch_alerts(ctx, report, dry_run=args.alert_dry_run, out=out, echo=True)
            stamp = time.strftime("%H:%M:%S", time.localtime(ctx.now))
            print(f"[{stamp}] {worst(f.level for f in report.findings)}  {len(events)} change(s)", file=out)
            for pr in problems:
                print(f"glguard: {pr}", file=err)
        except ConfigError:
            raise
        except Exception as exc:
            print(f"glguard: run failed: {type(exc).__name__}: {exc}", file=err)
        loops += 1
        if max_loops and loops >= max_loops:
            return 0
        try:
            sleep(args.interval)
        except KeyboardInterrupt:
            return 0


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        if args.cmd == "check":
            return cmd_check(args)
        if args.cmd == "llm":
            return cmd_llm(args)
        if args.cmd == "status":
            return cmd_status(args)
        return cmd_watch(args)
    except ConfigError as exc:
        print(f"glguard: {exc}", file=sys.stderr)
        return 3
    except KeyboardInterrupt:
        return 130
    except Exception as exc:
        print(f"glguard: unexpected error: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 3


if __name__ == "__main__":
    sys.exit(main())
