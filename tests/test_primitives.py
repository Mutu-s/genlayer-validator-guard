"""keccak, ABI codec, YAML fallback parser (against the real shipped file), env/config parsing."""
import sys

import pytest

import glguard as g
from conftest import FIX, fixture_text


def test_keccak_vectors():
    # reference values computed with @noble/hashes keccak_256 (the explorer's implementation)
    assert g.keccak256(b"").hex() == "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470"
    assert g.keccak256(b"abc").hex() == "4e03657aea45a94fc7d47ba826c8d667c0d1e6e33a64a036ec44f58fa12d6c45"
    # rate boundary (136 bytes) and multi-block inputs
    assert g.keccak256(b"a" * 135).hex() == "34367dc248bbd832f4e3e69dfaac2f92638bd0bbd18f2912ba4ef454919cf446"
    assert g.keccak256(b"a" * 136).hex() == "a6c4d403279fe3e0af03729caada8374b5ca54d8065329a3ebcaeb4b60aa386e"
    assert g.keccak256(b"a" * 200).hex() == "96ea54061def936c4be90b518992fdc6f12f535068a256229aca54267b4d084d"


@pytest.mark.parametrize("sig,sel", [
    ("transfer(address,uint256)", "a9059cbb"),
    ("owner()", "8da5cb5b"),
    ("epoch()", "900cf0cf"),
    ("epochMinDuration()", "1bc2359a"),
    ("epochZeroMinDuration()", "cd856235"),
    ("epochEven()", "96be02a7"),
    ("epochOdd()", "fafebac5"),
    ("validatorMinStake()", "1538faf2"),
    ("selectableValidators()", "2d2f135d"),
    ("getAllBannedValidators(uint256,uint256)", "6461cf56"),
    ("getAllQuarantinedValidators(uint256,uint256)", "510a6f26"),
    ("validatorView(address)", "b83f5b39"),
    ("operator()", "570ca735"),
    ("getAddress(string)", "bf40fac1"),
])
def test_selectors_documented(sig, sel):
    assert g.selector(sig) == sel


def test_abi_roundtrip_dynamic_array_of_tuples():
    a = "0x" + "11" * 20
    # offset(32) | len=2 | (addr, 7, true) | (addr, 9, false)
    words = [32, 2, int(a, 16), 7, 1, int(a, 16), 9, 0]
    data = "0x" + "".join(f"{w:064x}" for w in words)
    (arr,) = g.abi_decode([g.BAN_T], data)
    assert arr == [[a, 7, True], [a, 9, False]]


def test_call_data_string_encoding():
    cd = g.call_data_string("getAddress(string)", "Staking")
    assert cd.startswith("0xbf40fac1")
    assert cd[10:74] == f"{32:064x}" and cd[74:138] == f"{7:064x}"
    assert cd[138:] == b"Staking".hex().ljust(64, "0")


def test_abi_rejects_short():
    with pytest.raises(ValueError):
        g.abi_decode(["uint"], "0x")


# ---- YAML ---------------------------------------------------------------

def _without_block_scalars(doc):
    doc = dict(doc)
    doc.pop("prompt_templates", None)
    return doc


def test_fallback_yaml_matches_pyyaml_on_real_file():
    yaml = pytest.importorskip("yaml")
    text = fixture_text("genvm-module-llm.yaml")
    mine = g.mini_yaml(text)
    ref = yaml.safe_load(text)
    assert _without_block_scalars(mine) == _without_block_scalars(ref)
    # block scalars are skipped on purpose but the keys must be there
    assert set(mine["prompt_templates"]) == set(ref["prompt_templates"])


def test_fallback_yaml_reads_the_fields_we_need():
    doc = g.mini_yaml(fixture_text("genvm-module-llm.yaml"))
    ob = doc["backends"]["openrouter"]
    assert ob["enabled"] is True and ob["key"] == "${ENV[OPENROUTERKEY]}"
    assert ob["models"]["deepseek/deepseek-v3.2"]["meta"]["greybox"] == {"text": 1}
    assert doc["backends"]["comput3"]["models"]["llama3:70b"]["supports_json"] is True  # colon in key
    assert doc["backends"]["unhardcoded"]["models"]["route:genvm-validator"]["meta"] == {"greybox": {"text": 0}}  # quoted key
    assert doc["backends"]["openai"]["enabled"] is False
    assert doc["backends"]["openai"]["models"]["gpt-4o"]["meta"] == {}  # '{} # comment'


def test_load_yaml_falls_back_when_pyyaml_missing(monkeypatch):
    monkeypatch.setitem(sys.modules, "yaml", None)  # import yaml -> ImportError
    doc = g.load_yaml("a:\n  b: 1  # c\n  c: [x, 2]\n")
    assert doc == {"a": {"b": 1, "c": ["x", 2]}}


def test_mini_yaml_rejects_what_it_cannot_parse():
    with pytest.raises(ValueError):
        g.mini_yaml("a:\n  - k: v\n")


# ---- env / config ---------------------------------------------------------

def test_env_parser_never_expands():
    env = g.parse_env_text('A=1\nexport B="x y"\n# c\nC=$(rm -rf /) # tail\nD=\n')
    assert env == {"A": "1", "B": "x y", "C": "$(rm -rf /)", "D": ""}


def test_env_file_sample():
    env = g.load_env_files([str(FIX / "env.sample")])
    assert env["OPENROUTERKEY"].startswith("sk-or-test") and env["EMPTYKEY"] == ""


def test_config_precedence_flag_env_file_default(tmp_path):
    ini = tmp_path / "c.ini"
    ini.write_text("[glguard]\nrunway_warn_h = 10\nops_url = http://file:1\nnetwork = bradbury\n")
    import argparse
    ns = {n: None for n in g.OPTIONS}
    ns.update(config=str(ini), env_file=None, ops_url="http://flag:2")
    cfg = g.build_cfg(argparse.Namespace(**ns), {"GLGUARD_RUNWAY_WARN_H": "20", "GLGUARD_RUNWAY_CRIT_H": "5"})
    assert cfg.ops_url == "http://flag:2"          # flag wins
    assert cfg.runway_warn_h == 20.0               # env beats file
    assert cfg.runway_crit_h == 5.0
    assert cfg.network == "bradbury"               # file
    assert cfg.disk_warn == 80.0                   # default


@pytest.mark.skipif(sys.version_info < (3, 11), reason="tomllib")
def test_toml_config(tmp_path):
    t = tmp_path / "c.toml"
    t.write_text('[glguard]\nnetwork = "clarke"\ndisk_warn = 70\n')
    assert g.load_config_file(str(t)) == {"network": "clarke", "disk_warn": 70}


def test_unknown_network_is_config_error(tmp_path):
    from conftest import make_args
    args = make_args(tmp_path, network="nope")
    with pytest.raises(g.ConfigError):
        g.build_cfg(args, {})


def test_detect_node_dir_and_versioned_llm_config(tmp_path):
    import glguard
    node = tmp_path / "node"
    (node / "bin").mkdir(parents=True)
    exe = node / "bin" / "genlayernode"
    exe.write_text("")
    proc = tmp_path / "proc"
    (proc / "4242").mkdir(parents=True)
    os_link = proc / "4242" / "exe"
    os_link.symlink_to(exe)
    (proc / "77").mkdir()
    (proc / "77" / "exe").symlink_to(tmp_path / "other")
    assert glguard.detect_node_dir(str(proc)) == str(node)
    for v in ("v0.6.0-rc17", "v0.9.0"):
        d = node / "opt" / "genvm" / v / "config"
        d.mkdir(parents=True)
        (d / "genvm-module-llm.yaml").write_text("backends: {}\n")
    assert glguard.find_llm_config(str(node), "v0.6.0-rc17").endswith("v0.6.0-rc17/config/genvm-module-llm.yaml")
    assert glguard.find_llm_config(str(node)).endswith("v0.9.0/config/genvm-module-llm.yaml")
