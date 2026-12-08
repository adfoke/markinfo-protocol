#!/usr/bin/env python3
"""
Markinfo Existence Proof Protocol v1.1 —— 独立一致性验证器（纯 stdlib）

本文件只依据 SPEC.md 的文字定义实现，不依赖任何第三方库或 TypeScript 代码。

用法:
    python3 markinfo_verify.py                # 跑 vectors 全量一致性（含 proof.schema.json 校验）
    python3 markinfo_verify.py --proof x.json [--data <file>] [--header-hex H] [--tx-hex T]
"""
from __future__ import annotations
from datetime import datetime, timezone
import hashlib
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
V = ROOT / "vectors"
HEX64 = re.compile(r"^[0-9a-f]{64}$")


# ---------- 规范 §2-§3：哈希原语 ----------
def sha256(b: bytes) -> bytes:
    return hashlib.sha256(b).digest()


def sha256d(b: bytes) -> bytes:
    return sha256(sha256(b))


def tag(s: str) -> bytes:
    return sha256(s.encode("utf-8"))


def hx(b: bytes) -> str:
    return b.hex()


def unh(s: str) -> bytes:
    if not isinstance(s, str) or len(s) % 2 != 0:
        raise ValueError("bad hex")
    return bytes.fromhex(s)


# ---------- 规范 §4：批次树 ----------
def leaf(data_hash: bytes) -> bytes:
    return sha256d(tag("markinfo/1/leaf") + data_hash)


def prev_leaf(prev_root: bytes) -> bytes:
    return sha256d(tag("markinfo/1/prev") + prev_root)


def node(a: bytes, b: bytes) -> bytes:
    return sha256d(tag("markinfo/1/node") + a + b)


def build_tree_from_leaves(leaves: list[bytes]) -> bytes:
    if not leaves:
        raise ValueError("empty batch")
    n = len(leaves)
    p = 1
    while p < n:
        p *= 2
    layer = list(leaves) + [leaves[-1]] * (p - n)
    while len(layer) > 1:
        layer = [node(layer[i], layer[i + 1]) for i in range(0, len(layer), 2)]
    return layer[0]


def root_from_path(
    data_hash: str,
    index: int,
    leaf_count: int,
    path: list[str],
    has_chained_root: bool = False,
) -> str:
    if not isinstance(leaf_count, int) or not isinstance(index, int):
        raise ValueError("index/leafCount must be int")
    if leaf_count < 1 or not (0 <= index < leaf_count):
        raise ValueError("index/leafCount out of range")
    if has_chained_root and index == 0:
        raise ValueError("evidence leaf cannot occupy slot 0 when batch.chainedRoot is present")
    depth = (leaf_count - 1).bit_length()
    if len(path) != depth:
        raise ValueError(f"path depth {len(path)} != {depth}")
    cur = leaf(unh(data_hash))
    pos = index
    for sib in path:
        if not HEX64.match(sib):
            raise ValueError("malformed path sibling")
        cur = node(cur, unh(sib)) if pos % 2 == 0 else node(unh(sib), cur)
        pos //= 2
    return hx(cur)


# ---------- 规范 §5：锚定载荷 ----------
MAGIC = b"MKI1"
VERSION = 1
PAYLOAD_LEN = 45


def decode_payload(p: str) -> tuple[int, str]:
    b = unh(p)
    if len(b) != PAYLOAD_LEN:
        raise ValueError("payload length")
    if b[:4] != MAGIC:
        raise ValueError("magic")
    if b[4] != VERSION:
        raise ValueError("version")
    return int.from_bytes(b[5:13], "big"), hx(b[13:])


# ---------- 规范 §7.4：Bitcoin 区块包含（SPV） ----------
def btc_merkle_root(txid: str, branch: list[str], position: int) -> str:
    if not HEX64.match(txid):
        raise ValueError("malformed txid")
    if not isinstance(position, int) or position < 0:
        raise ValueError("invalid position")
    cur = unh(txid)[::-1]
    pos = position
    for sib in branch:
        if not HEX64.match(sib):
            raise ValueError("malformed merkle branch item")
        s = unh(sib)[::-1]
        cur = sha256d(cur + s) if pos % 2 == 0 else sha256d(s + cur)
        pos //= 2
    return hx(cur[::-1])


def header_fields(header_hex: str) -> tuple[str, str, int]:
    b = unh(header_hex)
    if len(b) != 80:
        raise ValueError("header must be 80 bytes")
    merkle_root = hx(b[36:68][::-1])
    block_hash = hx(sha256d(b)[::-1])
    timestamp = int.from_bytes(b[68:72], "little")
    return merkle_root, block_hash, timestamp


def iso_utc(unix_sec: int) -> str:
    return datetime.fromtimestamp(unix_sec, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000Z")


# ---------- 规范 §7.6：BIP144 感知交易解析（含 CompactSize 与 txid 计算） ----------
def read_compact_size(b: bytes, off: int) -> tuple[int, int]:
    if off >= len(b):
        raise ValueError("truncated compactSize")
    v = b[off]
    if v < 0xFD:
        return v, off + 1
    if v == 0xFD:
        if off + 3 > len(b):
            raise ValueError("truncated compactSize16")
        return int.from_bytes(b[off + 1:off + 3], "little"), off + 3
    if v == 0xFE:
        if off + 5 > len(b):
            raise ValueError("truncated compactSize32")
        return int.from_bytes(b[off + 1:off + 5], "little"), off + 5
    raise ValueError("unsupported compactSize64")


def extract_op_return_pushes(script: bytes) -> list[str]:
    out: list[str] = []
    j = 1
    while j < len(script):
        op = script[j]
        if 1 <= op <= 75:
            length, start = op, j + 1
        elif op == 0x4C:
            if j + 2 > len(script):
                raise ValueError("truncated OP_PUSHDATA1")
            length, start = script[j + 1], j + 2
        elif op == 0x4D:
            if j + 3 > len(script):
                raise ValueError("truncated OP_PUSHDATA2")
            length, start = int.from_bytes(script[j + 1:j + 3], "little"), j + 3
        elif op == 0x4E:
            if j + 5 > len(script):
                raise ValueError("truncated OP_PUSHDATA4")
            length, start = int.from_bytes(script[j + 1:j + 5], "little"), j + 5
        else:
            break
        if start + length > len(script):
            raise ValueError("truncated OP_RETURN push")
        out.append(hx(script[start:start + length]))
        j = start + length
    return out


def parse_tx(tx_hex: str) -> tuple[str, list[str]]:
    """解析原始交易，返回 (显示序 txid, 全部 OP_RETURN 推送载荷列表)"""
    b = unh(tx_hex)
    if len(b) < 10:
        raise ValueError("tx too short")
    i = 4
    segwit = b[i] == 0x00 and b[i + 1] == 0x01
    if segwit:
        i += 2
    body_start = i
    vin, i = read_compact_size(b, i)
    if vin == 0:
        raise ValueError("tx has 0 inputs")
    for _ in range(vin):
        if i + 36 > len(b):
            raise ValueError("truncated tx input")
        i += 36
        sl, i = read_compact_size(b, i)
        if i + sl + 4 > len(b):
            raise ValueError("truncated input script/sequence")
        i += sl + 4
    vout, i = read_compact_size(b, i)
    payloads: list[str] = []
    for _ in range(vout):
        if i + 8 > len(b):
            raise ValueError("truncated tx output")
        i += 8
        sl, i = read_compact_size(b, i)
        if i + sl > len(b):
            raise ValueError("truncated output script")
        script = b[i:i + sl]
        i += sl
        if len(script) >= 2 and script[0] == 0x6A:
            payloads.extend(extract_op_return_pushes(script))
    body_end = i
    if segwit:
        for _ in range(vin):
            items, i = read_compact_size(b, i)
            for _ in range(items):
                item_len, i = read_compact_size(b, i)
                if i + item_len > len(b):
                    raise ValueError("truncated witness item")
                i += item_len
    if i + 4 != len(b):
        raise ValueError("malformed tx locktime/trailing bytes")
    non_witness = (b[:4] + b[body_start:body_end] + b[i:i + 4]) if segwit else b
    txid = hx(sha256d(non_witness)[::-1])
    return txid, payloads


# ---------- 规范 §7：完整验证 ----------
def verify(
    proof: dict,
    data: bytes | None = None,
    header_hex: str | None = None,
    anchor_tx_hex: str | None = None,
    block_status: dict | None = None,
    min_confs: int = 6,
) -> dict:
    # 7.0 结构头校验
    if not isinstance(proof, dict):
        return {"result": "INVALID", "class": "anchor"}
    if proof.get("type") != "MarkinfoExistenceProof" or proof.get("version") != 1:
        return {"result": "INVALID", "class": "anchor"}
    ev, lf, tree, batch, anch = (
        proof.get("evidence"), proof.get("leaf"), proof.get("tree"),
        proof.get("batch"), proof.get("anchor"),
    )
    if not all(isinstance(x, dict) for x in (ev, lf, tree, batch, anch)):
        return {"result": "INVALID", "class": "anchor"}
    if ev.get("hashAlg") != "sha256":
        return {"result": "INVALID", "class": "data"}
    if lf.get("paddingRule") != "dup-last-v1":
        return {"result": "INVALID", "class": "tree"}

    # 7.1 data
    ev_hash = ev.get("hash", "")
    if data is not None:
        if hx(sha256(data)) != ev_hash:
            return {"result": "INVALID", "class": "data"}
    elif not isinstance(ev_hash, str) or not HEX64.match(ev_hash):
        return {"result": "INVALID", "class": "data"}

    # 7.2 tree
    has_chained = bool(batch.get("chainedRoot"))
    try:
        recomputed = root_from_path(ev_hash, lf["index"], tree["leafCount"], tree["path"], has_chained_root=has_chained)
    except Exception:
        return {"result": "INVALID", "class": "tree"}
    if recomputed != tree.get("root"):
        return {"result": "INVALID", "class": "tree"}

    # 7.3 anchor payload consistency
    try:
        bid, root = decode_payload(anch["payload"])
        batch_id_int = int(batch["id"])
    except Exception:
        return {"result": "INVALID", "class": "anchor"}
    if root != tree["root"] or batch_id_int != bid:
        return {"result": "INVALID", "class": "anchor"}
    txid = anch.get("txid", "")
    if anch.get("network") == "bitcoin" and (not isinstance(txid, str) or not HEX64.match(txid)):
        return {"result": "INVALID", "class": "anchor"}

    # 7.3b script + txid binding（有 tx 数据时必同时查 txid 与 OP_RETURN，规范 §7.3 & §7.6）
    script_checked = False
    if anchor_tx_hex is not None:
        try:
            real_txid, op_returns = parse_tx(anchor_tx_hex)
        except Exception:
            return {"result": "INVALID", "class": "script"}
        if real_txid != txid:
            return {"result": "INVALID", "class": "script"}
        if anch["payload"] not in op_returns:
            return {"result": "INVALID", "class": "script"}
        script_checked = True

    # 7.4 inclusion（SPV + 区块头时间戳提取 + 可选主链状态）
    if header_hex is not None:
        if anch.get("blockHash") is None or anch.get("merkleBranch") is None or anch.get("position") is None:
            return {"result": "INVALID", "class": "inclusion"}
        try:
            hdr_root, blk_hash, hdr_ts = header_fields(header_hex)
            calc_root = btc_merkle_root(txid, anch["merkleBranch"], anch["position"])
        except Exception:
            return {"result": "INVALID", "class": "inclusion"}
        if hdr_root != calc_root or blk_hash != anch["blockHash"]:
            return {"result": "INVALID", "class": "inclusion"}

        blk_time_iso = iso_utc(hdr_ts)
        upper_iso = iso_utc(hdr_ts + 7200)
        eff_confs = anch.get("confirmationsAtIssue") or 0
        best_chain_checked = False

        if block_status is not None:
            if not block_status.get("inBestChain"):
                return {"result": "INVALID", "class": "inclusion"}
            if block_status.get("height") is not None and anch.get("height") is not None:
                if block_status["height"] != anch["height"]:
                    return {"result": "INVALID", "class": "inclusion"}
            best_chain_checked = True
            if block_status.get("confirmations") is not None:
                eff_confs = block_status["confirmations"]

        if eff_confs < min_confs:
            return {
                "result": "PROVISIONAL", "class": None, "level": "full" if script_checked else "spv",
                "blockTimeISO": blk_time_iso, "timeUpperBound": upper_iso,
                "scriptChecked": script_checked, "bestChainChecked": best_chain_checked,
            }
        return {
            "result": "VALID", "class": None, "level": "full" if script_checked else "spv",
            "blockTimeISO": blk_time_iso, "timeUpperBound": upper_iso,
            "scriptChecked": script_checked, "bestChainChecked": best_chain_checked,
        }

    # 无链上数据：仅密码学自洽，绝不报 VALID
    return {"result": "PROVISIONAL", "class": None, "level": "crypto", "scriptChecked": script_checked}


# ---------- 轻量内置 proof.schema.json 校验器（零外部依赖） ----------
def check_schema(proof: dict, schema: dict) -> list[str]:
    errs: list[str] = []

    def check_node(val: object, sch: dict, path: str) -> None:
        if "const" in sch and val != sch["const"]:
            errs.append(f"{path}: expected const {sch['const']!r}, got {val!r}")
            return
        if "enum" in sch and val not in sch["enum"]:
            errs.append(f"{path}: {val!r} not in {sch['enum']!r}")
            return
        t = sch.get("type")
        if t == "object":
            if not isinstance(val, dict):
                errs.append(f"{path}: expected object"); return
            for req in sch.get("required", []):
                if req not in val:
                    errs.append(f"{path}.{req}: missing required key")
            for k, sub in sch.get("properties", {}).items():
                if k in val:
                    check_node(val[k], sub, f"{path}.{k}")
        elif t == "array":
            if not isinstance(val, list):
                errs.append(f"{path}: expected array"); return
            for idx, item in enumerate(val):
                check_node(item, sch["items"], f"{path}[{idx}]")
        elif t == "string":
            if not isinstance(val, str):
                errs.append(f"{path}: expected string"); return
            if "pattern" in sch and not re.match(sch["pattern"], val):
                errs.append(f"{path}: {val!r} fails pattern {sch['pattern']}")
            if "maxLength" in sch and len(val) > sch["maxLength"]:
                errs.append(f"{path}: exceeds maxLength {sch['maxLength']}")
        elif t == "integer":
            if not isinstance(val, int) or isinstance(val, bool):
                errs.append(f"{path}: expected integer"); return
            if "minimum" in sch and val < sch["minimum"]:
                errs.append(f"{path}: {val} < minimum {sch['minimum']}")

    check_node(proof, schema, "$")
    return errs


# ---------- 一致性运行：吃 vectors ----------
def run_vectors() -> int:
    fails, total = [], 0
    schema = json.loads((ROOT / "proof.schema.json").read_text())

    # 1) 标准 tree 族
    for f in sorted((V / "tree").glob("n*.json")):
        t = json.loads(f.read_text())
        total += 1
        if hx(tag("markinfo/1/leaf")) != t["tagLeaf"] or hx(tag("markinfo/1/node")) != t["tagNode"]:
            fails.append(f"{t['id']}: tag mismatch"); continue
        for item in t["items"]:
            if leaf(unh(item["dataHash"])) != unh(item["leaf"]):
                fails.append(f"{t['id']}: leaf {item['src']}"); break
        for pr in t["proofs"]:
            got = root_from_path(t["items"][pr["index"]]["dataHash"], pr["index"], t["leafCount"], pr["path"])
            if got != pr["root"]:
                fails.append(f"{t['id']} proof[{pr['index']}] root {got} != {pr['root']}")

    # 1b) 滚动日历链 tree/chained.json
    chained_file = V / "tree" / "chained.json"
    if chained_file.exists():
        t = json.loads(chained_file.read_text())
        total += 1
        if hx(tag("markinfo/1/prev")) != t["tagPrev"]:
            fails.append(f"{t['id']}: tagPrev mismatch")
        elif hx(prev_leaf(unh(t["prevRoot"]))) != t["prevLeaf"]:
            fails.append(f"{t['id']}: prevLeaf mismatch")
        else:
            full_leaves = [unh(t["prevLeaf"])] + [leaf(unh(it["dataHash"])) for it in t["items"]]
            if hx(build_tree_from_leaves(full_leaves)) != t["root"]:
                fails.append(f"{t['id']}: chained tree root mismatch")
            for pr in t["proofs"]:
                got = root_from_path(t["items"][pr["index"] - 1]["dataHash"], pr["index"], t["leafCount"], pr["path"], has_chained_root=True)
                if got != pr["root"]:
                    fails.append(f"{t['id']} proof[{pr['index']}] root {got} != {pr['root']}")

    # 2) anchor 族
    a = json.loads((V / "anchor" / "payload.json").read_text())
    for c in a["cases"]:
        total += 1
        bid, root = decode_payload(c["payload"])
        if str(bid) != c["batchId"] or root != c["root"]:
            fails.append(f"anchor {c['batchId']}")

    # 3) proof 族（正 + 负）
    for fam in ("positive", "negative"):
        doc = json.loads((V / "proof" / f"{fam}.json").read_text())
        for c in doc["cases"]:
            total += 1
            if fam == "positive":
                sch_errs = check_schema(c["proof"], schema)
                if sch_errs:
                    fails.append(f"{c['id']}: schema violations {sch_errs}")
                    continue
            ctx = c.get("context", {})
            data = ctx["dataSrc"].encode("utf-8") if "dataSrc" in ctx else None
            res = verify(
                c["proof"], data=data,
                header_hex=ctx.get("headerHex"), anchor_tx_hex=ctx.get("anchorTxHex"),
            )
            want = c["expect"]
            if want == "pass-crypto":
                ok = res["result"] == "PROVISIONAL" and res.get("level") == "crypto"
            elif want == "pass-spv":
                ok = res["result"] == "VALID" and res.get("level") == "spv" and bool(res.get("blockTimeISO"))
            elif want == "pass-full":
                ok = res["result"] == "VALID" and res.get("level") == "full" and res.get("scriptChecked") is True and bool(res.get("blockTimeISO"))
            else:
                ok = res["result"] == "INVALID" and want == f"fail-{res['class']}"
            if not ok:
                fails.append(f"{c['id']}: expect {want}, got {res}")

    for x in fails:
        print("✗", x)
    print(f"markinfo-conformance: {total - len(fails)}/{total} 组断言通过" if not fails else f"{len(fails)} 处失败")
    return 1 if fails else 0


def main() -> None:
    args = sys.argv[1:]
    if not args:
        sys.exit(run_vectors())
    proof = json.loads(Path(args[args.index("--proof") + 1]).read_text())
    data = Path(args[args.index("--data") + 1]).read_bytes() if "--data" in args else None
    hh = args[args.index("--header-hex") + 1] if "--header-hex" in args else None
    th = args[args.index("--tx-hex") + 1] if "--tx-hex" in args else None
    print(json.dumps(verify(proof, data, hh, th), ensure_ascii=False))


if __name__ == "__main__":
    main()
