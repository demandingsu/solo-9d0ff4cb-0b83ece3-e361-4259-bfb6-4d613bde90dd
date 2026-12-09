#!/usr/bin/env python3
"""项目自测：核心扫描器 / 样例 / HTTP API / 内存缩放。

用法：
    python3 scripts/selftest.py                # 全部功能测试
    python3 scripts/selftest.py --memory-probe 96   # 内存探针子进程模式

退出码 0 表示全部通过。HTTP 测试需要 fastapi/httpx（Docker 测试目标或
pip install -r requirements-dev.txt）；缺失时跳过 HTTP 段并明确提示。
"""

from __future__ import annotations

import io
import json
import os
import resource
import subprocess
import sys
import tempfile
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from app.sample_factory import (  # noqa: E402
    PAGE_NAMES,
    build_zip_bytes,
    demo_pages,
    generate_all,
    make_png,
)
from app.zip_recovery import (  # noqa: E402
    ConcatReader,
    LOCAL_HEADER_SIZE,
    ResumeOffsetMismatch,
    StreamingZipWriter,
    continue_resume_scan,
    normalize_expected_pages,
    recover_package,
    resume_package,
    scan_archive,
)

FOUR = PAGE_NAMES[:4]
DUP_NAMES = FOUR

FAILURES: list[str] = []
CHECKS = 0


def check(cond: bool, msg: str) -> None:
    global CHECKS
    CHECKS += 1
    print(("  PASS " if cond else "  FAIL ") + msg)
    if not cond:
        FAILURES.append(msg)


def section(title: str) -> None:
    print("\n" + "#" * 80)
    print("# " + title)
    print("#" * 80)


# ---------------------------------------------------------------------------
# 内存探针（在独立子进程中运行，输出峰值 RSS）
# ---------------------------------------------------------------------------

def memory_probe(size_mib: int, work_dir: Path) -> int:
    big_zip = work_dir / f"big_{size_mib}mb.zip"
    out_zip = work_dir / f"big_{size_mib}mb.out.zip"
    pattern = (b"0123456789ABCDEF" * (1024 * 1024 // 16))  # 恰好 1 MiB

    # 用流式 writer 构造单页大包（构造过程本身也不持有整页）
    with StreamingZipWriter(big_zip) as writer:
        with writer.entry("big_page.bin") as sink:
            for _ in range(size_mib):
                sink.write(pattern)

    result = recover_package(str(big_zip), ["big_page.bin"], str(out_zip))
    assert result["summary"]["recovered"] == 1, result["summary"]
    assert out_zip.stat().st_size > size_mib * 1024 * 1024

    rss_kb = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    hwm_kb = _vm_high_water_kb()
    print(f"MEM_PROBE_RSS size_mib={size_mib} rusage_kb={rss_kb} "
          f"hwm_kb={hwm_kb if hwm_kb is not None else -1}")
    return 0


def _vm_high_water_kb() -> int | None:
    """读取 Linux /proc/self/status 的 VmHWM（进程自身 RSS 高水位）。

    用 subprocess 从已导入 fastapi 的父进程 fork+exec 探针时，
    getrusage(RUSAGE_SELF) 可能携带 fork 前父进程的峰值，VmHWM 以
    exec 后的新地址空间为准，更能反映探针自身的内存占用。
    """
    try:
        for line in Path("/proc/self/status").read_text(encoding="utf-8").splitlines():
            if line.startswith("VmHWM:"):
                return int(line.split()[1])
    except OSError:
        return None
    return None


# ---------------------------------------------------------------------------
# 核心场景
# ---------------------------------------------------------------------------

def assert_zip_contents(path: Path, expected: dict[str, bytes]) -> None:
    with zipfile.ZipFile(path) as zf:
        bad = zf.testzip()
        check(bad is None, f"输出 ZIP {path.name} 完整性 testzip 通过")
        check(sorted(zf.namelist()) == sorted(expected.keys()),
              f"输出 ZIP {path.name} 条目集合正确：{zf.namelist()}")
        for name, data in expected.items():
            check(zf.read(name) == data, f"输出页 {name} 字节与源页完全一致")


def run_core_tests(samples_dir: Path, tmp: Path) -> None:
    section("1. 样例生成与五大场景（核心扫描器 + 打包）")
    expected_map = generate_all(samples_dir)
    pages = demo_pages()

    # 1.1 完好包
    res, out = _recover(samples_dir / "good_scan.zip", PAGE_NAMES,
                        tmp / "good.out.zip")
    check(res["summary"]["recovered"] == 6, "good_scan：6 页全部恢复")
    check(res["summary"]["rescan"] == 0, "good_scan：补扫清单为空")
    check(res["scan"]["status"] == "completed", "good_scan：扫描 completed")
    assert_zip_contents(out, pages)

    # 1.2 截断包
    trunc_path = samples_dir / "truncated_scan.zip"
    res, out = _recover(trunc_path, PAGE_NAMES, tmp / "trunc.out.zip")
    scan = res["scan"]
    check(scan["status"] == "stopped", "truncated：扫描状态 stopped")
    check(scan["reason"] == "truncated_data",
          f"truncated：停止原因 truncated_data（实际 {scan['reason']}）")
    p5 = next(e for e in res["entries"] if e["name"] == "page_005.png")
    check(p5["verification"] == "truncated_data",
          "truncated：page_005 记录为 truncated_data")
    check(scan["stop_offset"] == p5["header_offset"],
          f"truncated：stop_offset={scan['stop_offset']} 等于截断条目头偏移 "
          f"{p5['header_offset']}")
    check(scan["error_offset"] == trunc_path.stat().st_size,
          "truncated：error_offset 等于截断后文件长度（EOF）")
    check(scan["last_complete_offset"] == p5["header_offset"],
          "truncated：last_complete_offset 指向上一边界")
    recovered_names = [p["name"] for p in res["recovered"]]
    check(recovered_names == PAGE_NAMES[:4],
          f"truncated：仅 page_001–004 入包（实际 {recovered_names}）")
    rescan = {i["name"]: i for i in res["rescan_list"]}
    check(set(rescan) == {"page_005.png", "page_006.png"},
          f"truncated：补扫清单恰为 page_005/006（实际 {set(rescan)}）")
    check(rescan["page_005.png"]["reason"] == "truncated_data",
          "truncated：page_005 补扫原因=truncated_data")
    check(rescan["page_006.png"]["reason"] == "missing",
          "truncated：page_006 补扫原因=missing（未写入）")
    with zipfile.ZipFile(out) as zf:
        check(zf.namelist() == PAGE_NAMES[:4],
              "truncated：结果 ZIP 顺序/内容条目为 page_001–004")
        check(zf.testzip() is None, "truncated：结果 ZIP CRC 通过")
        for n in PAGE_NAMES[:4]:
            check(zf.read(n) == pages[n], f"truncated：恢复内容 {n} 一致")

    # 1.3 重名包（两份都完好也必须补扫）
    res, out = _recover(samples_dir / "duplicate_names.zip", DUP_NAMES,
                        tmp / "dup.out.zip")
    check(res["summary"]["recovered"] == 3,
          f"duplicate：恢复 3 页（实际 {res['summary']['recovered']}）")
    check(res["summary"]["rescan"] == 1, "duplicate：补扫 1 页")
    item = res["rescan_list"][0]
    check(item["name"] == "page_002.png"
          and item["reason"] == "duplicate_name",
          "duplicate：page_002 以 duplicate_name 进入补扫清单")
    check(len(item["occurrences"]) == 2
          and all(o["verification"] == "ok" for o in item["occurrences"]),
          "duplicate：两份同名条目均 CRC 完好，仍按规则补扫")
    with zipfile.ZipFile(out) as zf:
        check(zf.namelist() == ["page_001.png", "page_003.png", "page_004.png"],
              f"duplicate：结果 ZIP 不含重名页（实际 {zf.namelist()}）")

    # 1.4 CRC 损坏包：边界完整 -> 扫描完成，坏页补扫，好页恢复
    res, out = _recover(samples_dir / "bad_crc.zip", FOUR,
                        tmp / "badcrc.out.zip")
    check(res["scan"]["status"] == "completed",
          f"bad_crc：扫描仍完成（实际 {res['scan']['status']}/"
          f"{res['scan']['reason']}）")
    rescan = {i["name"]: i for i in res["rescan_list"]}
    check(set(rescan) == {"page_003.png"}
          and rescan["page_003.png"]["reason"] == "crc_mismatch",
          "bad_crc：仅 page_003 因 crc_mismatch 补扫")
    check([p["name"] for p in res["recovered"]] ==
          ["page_001.png", "page_002.png", "page_004.png"],
          "bad_crc：其余三页恢复")
    assert_zip_contents(out, {n: pages[n] for n in
                              ["page_001.png", "page_002.png", "page_004.png"]})

    # 1.5 无中央目录包
    res, out = _recover(samples_dir / "no_central_dir.zip", FOUR,
                        tmp / "nocd.out.zip")
    check(res["scan"]["status"] == "completed"
          and res["scan"]["reason"] == "eof_after_local_entries",
          f"no_central_dir：EOF 结束且全部核验（实际 "
          f"{res['scan']['status']}/{res['scan']['reason']}）")
    check(res["summary"]["recovered"] == 4 and res["summary"]["rescan"] == 0,
          "no_central_dir：4 页全部恢复，证明不依赖中央目录")
    assert_zip_contents(out, {n: pages[n] for n in FOUR})

    section("2. 边界与不支持类型")
    run_edge_tests(tmp)

    section("3. 预期页名规范化与中文路径")
    check(normalize_expected_pages(
        [json.dumps(["a.png", "b.png"]), "c.png", "d.png\n e.png , f.png"])
        == ["a.png", "b.png", "c.png", "d.png", "e.png", "f.png"],
        "normalize：JSON 数组 + 重复字段 + 换行/逗号分隔合并去重")
    check(normalize_expected_pages(["x.png", "x.png", "  "]) == ["x.png"],
          "normalize：去重并忽略空白")

    cn_data = make_png(rgb=(10, 200, 120), seed=7)
    raw, _ = build_zip_bytes([("扫描页/第001页.png", cn_data, 8)])
    cn_path = tmp / "cn-name.zip"
    cn_path.write_bytes(raw)
    cn_out = tmp / "cn.out.zip"
    res = recover_package(cn_path, ["扫描页/第001页.png"], cn_out)
    check(res["summary"]["recovered"] == 1, "UTF-8 中文条目名精确匹配并恢复")
    with zipfile.ZipFile(cn_out) as zf:
        check(zf.read("扫描页/第001页.png") == cn_data,
              "UTF-8 中文条目内容一致且输出头带 UTF-8 标志")


def _recover(src: Path, names: list[str], out: Path):
    return recover_package(str(src), names, str(out)), out


def _patch_flags(path: Path, header_offset: int, mutate) -> None:
    data = bytearray(path.read_bytes())
    pos = header_offset + 6  # local header 中 flags 字段
    flags = int.from_bytes(data[pos:pos + 2], "little")
    flags = mutate(flags)
    data[pos:pos + 2] = flags.to_bytes(2, "little")
    path.write_bytes(bytes(data))


def run_edge_tests(tmp: Path) -> None:
    # 2.1 重名且其中一份 CRC 损坏 -> 仍是 duplicate_name
    data1 = b"good-page-content-0123456789-" * 200
    data2 = b"another-copy-content-abcdef-" * 200
    raw, man = build_zip_bytes([
        ("dup.png", data1, 0),
        ("dup.png", data2, 0),
    ])
    bad_dup = bytearray(raw)
    flip = man[1]["data_offset"] + 8
    bad_dup[flip] ^= 0xFF
    p = tmp / "dup-one-bad.zip"
    p.write_bytes(bytes(bad_dup))
    res = recover_package(p, ["dup.png"], tmp / "dup-one-bad.out.zip")
    item = res["rescan_list"][0]
    verifs = [o["verification"] for o in item["occurrences"]]
    check(item["reason"] == "duplicate_name" and len(verifs) == 2,
          f"重名两份（含损坏）仍判 duplicate_name（核验状态 {verifs}）")
    check("ok" in verifs and "crc_mismatch" in verifs,
          "重名场景下两份的核验状态被分别记录")
    with zipfile.ZipFile(tmp / "dup-one-bad.out.zip") as zf:
        check(zf.namelist() == [], "无合格页时输出为空但合法的 ZIP")

    # 2.2 加密标志条目：跳过并继续扫描后续正常条目
    raw, man = build_zip_bytes([
        ("secret.png", b"encrypted-looking-bytes" * 50, 0),
        ("ok.png", demo_pages()["page_001.png"], 8),
    ])
    enc = tmp / "encrypted.zip"
    enc.write_bytes(raw)
    _patch_flags(enc, man[0]["header_offset"], lambda f: f | 0x0001)
    res = recover_package(enc, ["secret.png", "ok.png"],
                          tmp / "encrypted.out.zip")
    check(res["scan"]["status"] == "completed",
          "加密条目可按头内尺寸跳过时扫描继续完成")
    e0 = res["entries"][0]
    check(e0["verification"] == "unsupported_encrypted",
          f"加密条目标记 unsupported_encrypted（实际 {e0['verification']}）")
    check([p["name"] for p in res["recovered"]] == ["ok.png"],
          "加密页补扫、后续正常页仍恢复")
    check(res["rescan_list"][0]["reason"] == "unsupported_encrypted",
          "加密预期页进入补扫清单并注明原因")

    # 2.3 数据描述符 bit3 -> 停止并报告偏移
    raw, man = build_zip_bytes([("desc.png", b"x" * 1000, 0)])
    desc = tmp / "descriptor.zip"
    desc.write_bytes(raw)
    _patch_flags(desc, man[0]["header_offset"], lambda f: f | 0x0008)
    res = recover_package(desc, ["desc.png"], tmp / "descriptor.out.zip")
    check(res["scan"]["status"] == "stopped"
          and res["scan"]["reason"] == "unsupported_data_descriptor"
          and res["scan"]["stop_offset"] == 0,
          "bit3 数据描述符：在条目偏移 0 停止并报告")

    # 2.4 ZIP64 哨兵 -> 停止
    raw, man = build_zip_bytes([("big64.png", b"y" * 100, 0)])
    z64 = tmp / "zip64.zip"
    z64.write_bytes(raw)
    data = bytearray(z64.read_bytes())
    csize_pos = man[0]["header_offset"] + 18  # CRC(14) 后是 csize
    data[csize_pos:csize_pos + 4] = (0xFFFFFFFF).to_bytes(4, "little")
    z64.write_bytes(bytes(data))
    res = recover_package(z64, ["big64.png"], tmp / "zip64.out.zip")
    check(res["scan"]["status"] == "stopped"
          and res["scan"]["reason"] == "unsupported_zip64",
          "ZIP64 哨兵：停止并报告 unsupported_zip64")

    # 2.5 第二个本地头签名被破坏 -> bad_signature 定界失败
    raw, man = build_zip_bytes([
        ("a.png", b"a" * 300, 0),
        ("b.png", b"b" * 300, 0),
    ])
    badsig = bytearray(raw)
    h2 = man[1]["header_offset"]
    badsig[h2:h2 + 4] = b"XXXX"
    p = tmp / "bad-signature.zip"
    p.write_bytes(bytes(badsig))
    res = recover_package(p, ["a.png", "b.png"], tmp / "badsig.out.zip")
    check(res["scan"]["reason"] == "bad_signature"
          and res["scan"]["stop_offset"] == h2,
          f"坏签名：stop_offset={res['scan']['stop_offset']} 等于第二头偏移 {h2}")
    check([e["name"] for e in res["entries"]] == ["a.png"],
          "坏签名前的条目 a.png 已正常解析")

    # 2.6 签名只写了 2 字节 -> truncated_signature
    cut = man[1]["header_offset"] + 2
    p = tmp / "trunc-sig.zip"
    p.write_bytes(raw[:cut])
    res = recover_package(p, ["a.png", "b.png"], tmp / "truncsig.out.zip")
    check(res["scan"]["reason"] == "truncated_signature"
          and res["scan"]["stop_offset"] == man[1]["header_offset"],
          "签名截断：报告 truncated_signature 与头偏移")

    # 2.7 小块分块 + Deflate 中途解压报错（读指针曾停在数据中部）：
    #     扫描必须按声明尺寸对齐边界并继续核验后续条目（回归 seek 对齐）
    big = bytes((i * 1103515245 + 12345) & 0xFF for i in range(200000))
    following = b"following-good-page-" * 4000
    raw2, man2 = build_zip_bytes([
        ("bad-deflate.bin", big, 8),
        ("good-next.bin", following, 8),
    ])
    corrupted = bytearray(raw2)
    corrupted[man2[0]["data_offset"]] ^= 0xFF  # 破坏 deflate 首字节
    p = tmp / "corrupt-deflate-mid.zip"
    p.write_bytes(bytes(corrupted))
    rep = scan_archive(str(p), chunk_size=64)
    check(rep.stop.status == "completed"
          and [e.name for e in rep.entries] ==
          ["bad-deflate.bin", "good-next.bin"],
          f"Deflate 中途损坏且分块很小：仍对齐边界扫完两条（stop="
          f"{rep.stop.status}/{rep.stop.reason}）")
    e0, e1 = rep.entries
    check(e0.verification in ("inflate_error", "crc_mismatch", "size_mismatch"),
          f"损坏 Deflate 条目记录失败状态（实际 {e0.verification}）")
    check(e1.verification == "ok", "损坏条目之后的好条目仍 CRC 校验通过")
    res = recover_package(p, ["bad-deflate.bin", "good-next.bin"],
                           tmp / "corrupt-deflate-mid.out.zip", chunk_size=64)
    check([p_["name"] for p_ in res["recovered"]] == ["good-next.bin"]
          and res["rescan_list"][0]["name"] == "bad-deflate.bin",
          "小块模式端到端：坏 Deflate 页补扫、后续好页入包")
    with zipfile.ZipFile(tmp / "corrupt-deflate-mid.out.zip") as zf:
        check(zf.read("good-next.bin") == following,
              "小块模式恢复的后续页字节一致")


# ---------------------------------------------------------------------------
# 续传（旧前缀 + 新尾段 == 拼接整包）
# ---------------------------------------------------------------------------

def _zip_pages(path: Path) -> dict[str, bytes]:
    with zipfile.ZipFile(path) as zf:
        return {n: zf.read(n) for n in zf.namelist()}


class _CountingFile:
    """包装磁盘文件，统计被读取的字节数（用于续传读取量断言）。"""

    def __init__(self, f):
        self.f = f
        self.read_bytes = 0

    def seek(self, *args):
        return self.f.seek(*args)

    def tell(self):
        return self.f.tell()

    def read(self, n=-1):
        chunk = self.f.read(n)
        self.read_bytes += len(chunk)
        return chunk

    def close(self):
        return self.f.close()


def run_resume_core_tests(tmp: Path) -> None:
    section("7. 断电尾段续传核心（等价拼接 / 偏移校验 / 读取量 / 重名转补扫）")
    pages = demo_pages()

    # ---- R1：与交付 truncated_scan 同构：截在 page_005 正文 1/3 ----------
    entries6 = [
        (PAGE_NAMES[i], pages[PAGE_NAMES[i]],
         0 if i % 2 == 0 else 8)
        for i in range(6)
    ]
    full6, man6 = build_zip_bytes(entries6)
    cut5 = man6[4]["data_offset"] + max(1, man6[4]["compressed_size"] // 3)
    old_a = full6[:cut5]
    tail_a = full6[cut5:]
    repo_trunc = ROOT / "samples" / "truncated_scan.zip"
    repo_scan = scan_archive(str(repo_trunc))
    check(repo_scan.file_size == cut5
          and repo_scan.stop.stop_offset == man6[4]["header_offset"]
          and repo_scan.stop.reason == "truncated_data",
          "R1 夹具参照：交付 truncated_scan.zip 的长度/停止偏移与同构切点一致"
          f"（repo size={repo_scan.file_size} stop={repo_scan.stop.stop_offset}；"
          f"夹具 cut={cut5} hdr={man6[4]['header_offset']}）")

    old_dir = tmp / "resume-a-old"
    old_dir.mkdir(parents=True)
    old_in = old_dir / "input.zip"
    old_in.write_bytes(old_a)
    old_out = old_dir / "recovered.zip"
    old_res = recover_package(str(old_in), PAGE_NAMES, str(old_out))
    check(old_res["summary"]["recovered"] == 4
          and old_res["scan"]["reason"] == "truncated_data",
          "R1：旧任务首恢复 page_001–004，page_005 正文截断")
    old_result_text = json.dumps(old_res, ensure_ascii=False)
    (old_dir / "result.json").write_text(old_result_text, encoding="utf-8")
    old_zip_bytes = old_out.read_bytes()
    old_result_bytes = (old_dir / "result.json").read_bytes()

    resumed_out = tmp / "resume-a.out.zip"
    res = resume_package(
        old_result=old_res, old_input_path=old_in, tail=tail_a,
        offset=len(old_a), output_zip_path=resumed_out,
        old_recovered_zip_path=old_out)
    full_a_path = tmp / "resume-a-full.zip"
    full_a_path.write_bytes(full6)
    ref_out = tmp / "resume-a-ref.zip"
    ref = recover_package(str(full_a_path), PAGE_NAMES, str(ref_out))

    check(res["scan"] == ref["scan"],
          f"R1：续传 scan 与拼接整包逐字段一致（stop={res['scan']['stop_offset']},"
          f" reason={res['scan']['reason']}）")
    check(res["entries"] == ref["entries"], "R1：续传 entries 与拼接整包一致")
    check(res["rescan_list"] == ref["rescan_list"], "R1：补扫清单与拼接整包一致")
    check(res["summary"] == ref["summary"]
          and res["summary"]["recovered"] == 6
          and res["summary"]["rescan"] == 0,
          "R1：摘要一致且 6 页全部恢复、补扫为空")
    got_pages = _zip_pages(resumed_out)
    ref_pages = _zip_pages(ref_out)
    check(set(got_pages) == set(PAGE_NAMES) and got_pages == ref_pages,
          "R1：新结果 ZIP 6 页内容与拼接整包恢复逐字节一致")
    with zipfile.ZipFile(resumed_out) as zf:
        check(zf.testzip() is None, "R1：新结果 ZIP testzip 通过")

    # 旧报告 / 旧恢复包原样保留
    check(old_out.read_bytes() == old_zip_bytes,
          "R1：续传后旧 recovered.zip 字节不变（原链接可取）")
    check((old_dir / "result.json").read_bytes() == old_result_bytes
          == old_result_text.encode("utf-8"),
          "R1：续传后旧 result.json 字节不变（原链接可取）")
    check([p["name"] for p in old_res["recovered"]] == PAGE_NAMES[:4],
          "R1：旧报告仍记录当初的 4 页恢复结果")

    # 偏移必须等于旧原包字节数
    for bad in (len(old_a) - 1, len(old_a) + 1,
                old_res["scan"]["stop_offset"], 0, -1):
        try:
            resume_package(
                old_result=old_res, old_input_path=old_in, tail=tail_a,
                offset=bad, output_zip_path=tmp / f"r1-bad-{bad}.zip",
                old_recovered_zip_path=old_out)
            check(False, f"R1：错误偏移 {bad} 必须被拒绝")
        except ResumeOffsetMismatch as exc:
            check(exc.old_size == len(old_a) and exc.submitted == bad,
                  f"R1：偏移 {bad}（≠旧包 {len(old_a)}）抛 ResumeOffsetMismatch")
        except (TypeError, ValueError):
            check(bad == -1, f"R1：非法偏移 {bad} 被拒绝")

    meta = res["resume"]
    check(meta["offset"] == len(old_a) and meta["tail_size"] == len(tail_a)
          and meta["concatenated_size"] == len(full6)
          and meta["scan_resume_offset"] == man6[4]["header_offset"],
          "R1：resume 血缘偏移/尺寸正确（续扫起点=page_005 头偏移）")
    check(meta["prefix_entries_reused"] == 4,
          "R1：4 个旧前缀条目沿用旧核验结论")
    check(meta["pages_reused_from_old_zip"] == 4
          and meta["pages_extracted_from_concat"] == 2,
          "R1：4 个旧页复用旧恢复包，边界页+新页从拼接流抽取")
    check(meta["concat_sha256"] == __import__("hashlib").sha256(full6).hexdigest(),
          "R1：concat_sha256 等于拼接整包 SHA-256")

    # ---- R2：读取量不随旧已验完条目体积增长 -------------------------------
    big1 = b"R2-BIG-PAGE-1-" + b"Z" * (2 * 1024 * 1024)
    big2 = b"R2-BIG-PAGE-2-" + b"Y" * (2 * 1024 * 1024)
    boundary = b"R2-BOUNDARY-" + b"B" * 4096
    big_full, man_b = build_zip_bytes([
        ("big1.bin", big1, 0), ("big2.bin", big2, 0),
        ("boundary.bin", boundary, 0)])
    cut_b = man_b[2]["data_offset"] + 100  # 边界页正文只写了 100 字节
    old_b = big_full[:cut_b]
    tail_b = big_full[cut_b:]
    old_b_dir = tmp / "resume-b-old"
    old_b_dir.mkdir(parents=True)
    old_b_in = old_b_dir / "input.zip"
    old_b_in.write_bytes(old_b)
    old_b_out = old_b_dir / "recovered.zip"
    old_b_res = recover_package(
        str(old_b_in), ["big1.bin", "big2.bin", "boundary.bin"], str(old_b_out))
    check(old_b_res["summary"]["recovered"] == 2, "R2：大体积前缀旧任务恢复 2 页")

    counting = _CountingFile(open(old_b_in, "rb"))
    reader = ConcatReader([counting, tail_b])
    rep_b, start_b = continue_resume_scan(
        reader, reader.total_size, old_b_res, chunk_size=1 << 20)
    old_reads = counting.read_bytes
    counting.close()
    check(old_reads < 200_000,
          f"R2：续传扫描从旧包只读 {old_reads} 字节（边界头+100 字节残体），"
          "远小于已验完前缀 4 MiB+，读取量不随旧条目体积增长")
    check(rep_b.stop.status == "completed"
          and rep_b.stop.reason == "central_directory_reached"
          and [e.name for e in rep_b.entries]
          == ["big1.bin", "big2.bin", "boundary.bin"]
          and rep_b.entries[2].verification == "ok",
          "R2：续扫补齐边界页并扫到中央目录，合并条目完整")

    big_full_path = tmp / "resume-b-full.zip"
    big_full_path.write_bytes(big_full)
    res_b = resume_package(
        old_result=old_b_res, old_input_path=old_b_in, tail=tail_b,
        offset=len(old_b), output_zip_path=tmp / "resume-b.out.zip",
        old_recovered_zip_path=old_b_out)
    ref_b = recover_package(
        str(big_full_path), ["big1.bin", "big2.bin", "boundary.bin"],
        str(tmp / "resume-b-ref.zip"))
    check(res_b["scan"] == ref_b["scan"] and res_b["entries"] == ref_b["entries"],
          "R2：大前缀场景续传与整包恢复一致")
    pages_b = _zip_pages(tmp / "resume-b.out.zip")
    check(pages_b["big1.bin"] == big1 and pages_b["big2.bin"] == big2
          and pages_b["boundary.bin"] == boundary,
          "R2：大前缀页内容（复用旧包）与补齐的边界页均正确")
    check(res_b["resume"]["pages_reused_from_old_zip"] == 2
          and res_b["resume"]["pages_extracted_from_concat"] == 1,
          "R2：打包阶段同样不重读两个旧大页正文（复用旧恢复包）")

    # ---- R3：旧包截在条目头的不同位置（签名/固定字段/文件名） -------------
    entries_c = [
        ("p1.png", pages["page_001.png"], 8),
        ("cutpage.png", pages["page_005.png"], 0),
        ("p3.png", pages["page_006.png"], 8),
    ]
    full_c, man_c = build_zip_bytes(entries_c)
    h_cut = man_c[1]["header_offset"]
    names_c = ["p1.png", "cutpage.png", "p3.png"]
    for label, cut_pos in [
        ("signature-4", h_cut + 4),
        ("fixed-fields", h_cut + 10),
        ("name-partial", h_cut + LOCAL_HEADER_SIZE + 3),
    ]:
        old_c = full_c[:cut_pos]
        tail_c = full_c[cut_pos:]
        d_c = tmp / f"resume-c-{label}"
        d_c.mkdir(parents=True)
        in_c = d_c / "input.zip"
        in_c.write_bytes(old_c)
        out_c = d_c / "rec.zip"
        old_c_res = recover_package(str(in_c), names_c, str(out_c))
        check(old_c_res["scan"]["reason"] == "truncated_header",
              f"R3[{label}]：旧包判定 truncated_header（实际 "
              f"{old_c_res['scan']['reason']}）")
        res_c = resume_package(
            old_result=old_c_res, old_input_path=in_c, tail=tail_c,
            offset=len(old_c), output_zip_path=tmp / f"resume-c-{label}.out.zip",
            old_recovered_zip_path=out_c)
        full_c_path = tmp / f"resume-c-{label}-full.zip"
        full_c_path.write_bytes(full_c)
        ref_c = recover_package(str(full_c_path), names_c,
                               str(tmp / f"resume-c-{label}-ref.zip"))
        check(res_c["scan"] == ref_c["scan"]
              and res_c["entries"] == ref_c["entries"]
              and res_c["rescan_list"] == ref_c["rescan_list"],
              f"R3[{label}]：截在条目头的续传结果与拼接整包完全一致")
        pc = _zip_pages(tmp / f"resume-c-{label}.out.zip")
        check(pc == {"p1.png": pages["page_001.png"],
                     "cutpage.png": pages["page_005.png"],
                     "p3.png": pages["page_006.png"]},
              f"R3[{label}]：三个页内容逐字节正确")

    # ---- R4：尾段出现另一条同名记录（后一条正文仍截断）-> 旧页改补扫 ------
    d1 = pages["page_001.png"]
    d2_first = pages["page_002.png"]
    d3 = pages["page_003.png"]
    d2_second = make_png(rgb=(20, 200, 120), seed=99)
    head_full_d, man_d = build_zip_bytes([
        ("page_001.png", d1, 8),
        ("page_002.png", d2_first, 0),
        ("page_003.png", d3, 8),
    ])
    head_local_d = head_full_d[:man_d[2]["end_offset"]]  # 仅本地条目，无 CD
    cut_d = man_d[2]["data_offset"] + man_d[2]["compressed_size"] // 2
    old_d = head_local_d[:cut_d]
    dup_full_d, man_dup_d = build_zip_bytes([("page_002.png", d2_second, 8)])
    dup_cut_d = (man_dup_d[0]["data_offset"]
                 + man_dup_d[0]["compressed_size"] // 2)
    dup_partial_d = dup_full_d[:dup_cut_d]
    tail_d = head_local_d[cut_d:] + dup_partial_d
    concat_d = old_d + tail_d
    names_d = ["page_001.png", "page_002.png", "page_003.png"]

    d_d = tmp / "resume-d-old"
    d_d.mkdir(parents=True)
    in_d = d_d / "input.zip"
    in_d.write_bytes(old_d)
    out_d = d_d / "rec.zip"
    old_d_res = recover_package(str(in_d), names_d, str(out_d))
    check([p["name"] for p in old_d_res["recovered"]]
          == ["page_001.png", "page_002.png"],
          "R4：旧任务曾找回 page_002（第一份完好同名记录）")
    old_d_zip_bytes = out_d.read_bytes()

    res_d = resume_package(
        old_result=old_d_res, old_input_path=in_d, tail=tail_d,
        offset=len(old_d), output_zip_path=tmp / "resume-d.out.zip",
        old_recovered_zip_path=out_d)
    check([p["name"] for p in res_d["recovered"]]
          == ["page_001.png", "page_003.png"],
          "R4：续传识别尾段第二条 page_002 后，原找回的 page_002 改为补扫")
    item2 = next(i for i in res_d["rescan_list"] if i["name"] == "page_002.png")
    states = [o["verification"] for o in item2["occurrences"]]
    check(item2["reason"] == "duplicate_name"
          and len(item2["occurrences"]) == 2
          and states == ["ok", "truncated_data"],
          f"R4：page_002 判 duplicate_name，两份状态 {states}（后一条仍截断）")
    trunc_off = next(o["header_offset"] for o in item2["occurrences"]
                     if o["verification"] == "truncated_data")
    check(res_d["scan"]["status"] == "stopped"
          and res_d["scan"]["reason"] == "truncated_data"
          and res_d["scan"]["stop_offset"] == trunc_off,
          "R4：停止偏移落在仍截断的后一条同名记录头")
    concat_d_path = tmp / "resume-d-concat.zip"
    concat_d_path.write_bytes(concat_d)
    ref_d = recover_package(str(concat_d_path), names_d,
                            str(tmp / "resume-d-ref.zip"))
    check(res_d["scan"] == ref_d["scan"]
          and res_d["rescan_list"] == ref_d["rescan_list"]
          and res_d["entries"] == ref_d["entries"],
          "R4：重名+后条截断场景与拼接整包恢复完全一致")
    pages_d = _zip_pages(tmp / "resume-d.out.zip")
    check("page_002.png" not in pages_d
          and pages_d["page_001.png"] == d1
          and pages_d["page_003.png"] == d3,
          "R4：新结果 ZIP 不含 page_002，其余页字节正确")
    old_pages_d = _zip_pages(out_d)
    check(old_pages_d["page_002.png"] == d2_first
          and out_d.read_bytes() == old_d_zip_bytes,
          "R4：旧恢复包仍按原内容保留（含原先找回的 page_002），字节不变")

    # ---- R5：旧包恰好完整停在条目边界（旧扫描 completed/EOF） -------------
    entries_e = [("e1.png", pages["page_001.png"], 0),
                ("e2.png", pages["page_002.png"], 8),
                ("e3.png", pages["page_003.png"], 0)]
    full_e, man_e = build_zip_bytes(entries_e)
    cut_e = man_e[1]["end_offset"]  # 前两条完整，第三条头都未开始
    old_e = full_e[:cut_e]
    tail_e = full_e[cut_e:]
    d_e = tmp / "resume-e-old"
    d_e.mkdir(parents=True)
    in_e = d_e / "input.zip"
    in_e.write_bytes(old_e)
    out_e = d_e / "rec.zip"
    names_e = ["e1.png", "e2.png", "e3.png"]
    old_e_res = recover_package(str(in_e), names_e, str(out_e))
    check(old_e_res["scan"]["status"] == "completed"
          and old_e_res["scan"]["reason"] == "eof_after_local_entries"
          and old_e_res["scan"]["stop_offset"] == len(old_e),
          "R5：旧包干净停在边界，旧扫描 completed/eof")
    res_e = resume_package(
        old_result=old_e_res, old_input_path=in_e, tail=tail_e,
        offset=len(old_e), output_zip_path=tmp / "resume-e.out.zip",
        old_recovered_zip_path=out_e)
    full_e_path = tmp / "resume-e-full.zip"
    full_e_path.write_bytes(full_e)
    ref_e = recover_package(str(full_e_path), names_e,
                            str(tmp / "resume-e-ref.zip"))
    check(res_e["scan"] == ref_e["scan"]
          and res_e["entries"] == ref_e["entries"]
          and [p["name"] for p in res_e["recovered"]] == names_e,
          "R5：旧扫描已 completed 的边界续传同样等价整包，3 页全恢复")
    check(_zip_pages(tmp / "resume-e.out.zip")
          == {"e1.png": pages["page_001.png"],
              "e2.png": pages["page_002.png"],
              "e3.png": pages["page_003.png"]},
          "R5：续传补齐的 e3 与复用的 e1/e2 内容均正确")


# ---------------------------------------------------------------------------
# HTTP 端到端（TestClient）
# ---------------------------------------------------------------------------

def run_http_tests(samples_dir: Path, tmp: Path) -> None:
    section("4. FastAPI HTTP 端到端（TestClient）")
    try:
        from fastapi.testclient import TestClient
    except ImportError:
        print("  SKIP 未安装 httpx/fastapi 测试依赖；HTTP 段跳过"
              "（可运行 scripts/demo_api.py 对真实服务验证）")
        return

    os.environ["RECOVERY_DATA_DIR"] = str(tmp / "jobs")
    os.environ["SAMPLES_DIR"] = str(samples_dir)
    from app.main import app  # noqa: E402

    client = TestClient(app)

    r = client.get("/healthz")
    check(r.status_code == 200 and r.json()["status"] == "ok", "GET /healthz")

    r = client.get("/docs")
    check(r.status_code == 200 and b"swagger" in r.content.lower(),
          "GET /docs 返回 Swagger UI")
    check(b"/static/swagger/swagger-ui-bundle.js" in r.content
          and b"/static/swagger/swagger-ui.css" in r.content,
          "GET /docs 引用本地托管的 Swagger 资源（离线可演示）")
    r = client.get("/static/swagger/swagger-ui-bundle.js")
    check(r.status_code == 200 and len(r.content) > 1_000_000
          and r.content[:20].startswith(b"/*! For license"),
          "本地 swagger-ui-bundle.js 可下载且内容完整")
    r = client.get("/static/swagger/swagger-ui.css")
    check(r.status_code == 200 and len(r.content) > 100_000,
          "本地 swagger-ui.css 可下载且内容完整")
    r = client.get("/")
    check(r.status_code == 200 and "扫描页断电恢复" in r.text, "GET / 中文演示首页")
    r = client.get("/samples/good_scan.zip")
    check(r.status_code == 200 and r.content[:4] == b"PK\x03\x04",
          "GET /samples/good_scan.zip 可下载随附样例")

    # 完好包 + JSON 数组预期页
    with open(samples_dir / "good_scan.zip", "rb") as f:
        r = client.post(
            "/api/recover",
            files={"file": ("good_scan.zip", f, "application/zip")},
            data={"expected_pages": json.dumps(PAGE_NAMES)},
        )
    check(r.status_code == 200, f"POST /api/recover 完好包 -> 200（{r.text[:300]}）")
    body = r.json()
    job_id = body["job_id"]
    check(body["summary"]["recovered"] == 6, "HTTP：完好包恢复 6 页")
    check(body["download_url"] == f"/downloads/{job_id}/recovered.zip",
          "HTTP：返回 download_url")
    check(body["archive"]["size"] == (samples_dir / "good_scan.zip").stat().st_size
          and len(body["archive"]["sha256"]) == 64,
          "HTTP：archive 元数据含大小与 sha256")

    r = client.get(body["download_url"])
    check(r.status_code == 200 and r.content[:2] == b"PK",
          "HTTP：download_url 下载结果 ZIP 200")
    with zipfile.ZipFile(io.BytesIO(r.content)) as zf:
        check(zf.testzip() is None and len(zf.namelist()) == 6,
              "HTTP：下载的 ZIP 完整且含 6 页")

    r = client.get(f"/api/jobs/{job_id}")
    check(r.status_code == 200 and r.json()["job_id"] == job_id,
          "HTTP：GET /api/jobs/{id} 可复查结果")
    r = client.get("/api/jobs/" + "0" * 32)
    check(r.status_code == 404, "HTTP：未知任务 404")
    r = client.get("/downloads/not-a-job/recovered.zip")
    check(r.status_code == 404, "HTTP：非法 job_id 下载 404")

    # 重复表单字段（dict + list 值会被 httpx 编码为多个同名 multipart 字段）
    with open(samples_dir / "good_scan.zip", "rb") as f:
        r = client.post(
            "/api/recover",
            files={"file": ("good_scan.zip", f, "application/zip")},
            data={"expected_pages": ["page_001.png", "page_002.png"]},
        )
    check(r.status_code == 200 and r.json()["summary"]["recovered"] == 2,
          f"HTTP：重复 expected_pages 表单字段被正确收集（status={r.status_code}）")

    # 截断样例经 HTTP：偏移与补扫清单透传
    with open(samples_dir / "truncated_scan.zip", "rb") as f:
        r = client.post(
            "/api/recover",
            files={"file": ("truncated_scan.zip", f, "application/zip")},
            data={"expected_pages": json.dumps(PAGE_NAMES)},
        )
    check(r.status_code == 200, "HTTP：截断包提交 200")
    tb = r.json()
    check(tb["scan"]["status"] == "stopped"
          and isinstance(tb["scan"]["stop_offset"], int)
          and tb["scan"]["stop_offset"] > 0,
          "HTTP：响应包含正整数 stop_offset")
    check({i["name"] for i in tb["rescan_list"]} ==
          {"page_005.png", "page_006.png"},
          "HTTP：补扫清单经 JSON 正确返回")

    # 参数错误
    r = client.post(
        "/api/recover",
        files={"file": ("x.zip", b"PK\x03\x04", "application/zip")},
        data={"expected_pages": ""},
    )
    check(r.status_code == 400, "HTTP：缺少预期页名 -> 400")
    r = client.post(
        "/api/recover",
        files={"file": ("empty.zip", b"", "application/zip")},
        data={"expected_pages": json.dumps(["a.png"])},
    )
    check(r.status_code == 400, "HTTP：空原包 -> 400")

    # ------------------------------------------------------------------
    # 续传 API：/api/recover/resume、/api/resume 别名、/api/recover 分流
    # ------------------------------------------------------------------
    section("4b. 续传 HTTP 端到端（偏移校验 / 新任务 / 旧链接不变 / 重名）")
    rp_pages = demo_pages()
    rp_entries = [
        (PAGE_NAMES[i], rp_pages[PAGE_NAMES[i]],
         0 if i % 2 == 0 else 8)
        for i in range(6)
    ]
    rp_full, rp_man = build_zip_bytes(rp_entries)
    rp_cut = rp_man[4]["data_offset"] + max(1, rp_man[4]["compressed_size"] // 3)
    rp_old = rp_full[:rp_cut]
    rp_tail = rp_full[rp_cut:]
    rp_fixture = tmp / "http-resume"
    rp_fixture.mkdir(parents=True, exist_ok=True)
    (rp_fixture / "old.zip").write_bytes(rp_old)
    (rp_fixture / "tail.bin").write_bytes(rp_tail)
    jobs_root = Path(os.environ["RECOVERY_DATA_DIR"])

    r = client.post(
        "/api/recover",
        files={"file": ("truncated-scan.zip", rp_old, "application/zip")},
        data={"expected_pages": json.dumps(PAGE_NAMES)},
    )
    check(r.status_code == 200, f"HTTP 续传夹具：旧截断包提交 200（{r.text[:300]}）")
    rp_old_job = r.json()
    rp_old_id = rp_old_job["job_id"]
    check(rp_old_job["summary"]["recovered"] == 4,
          "HTTP 续传：旧任务首恢复 4 页")
    rp_old_job_json = client.get(f"/api/jobs/{rp_old_id}").content
    rp_old_zip_resp = client.get(rp_old_job["download_url"])
    check(rp_old_zip_resp.status_code == 200, "HTTP 续传：旧恢复包下载 200")
    rp_old_zip_bytes = rp_old_zip_resp.content
    rp_old_disk_result = (jobs_root / rp_old_id / "result.json").read_bytes()
    rp_old_disk_zip = (jobs_root / rp_old_id / "recovered.zip").read_bytes()

    spec = client.get("/openapi.json").json()
    check("/api/recover/resume" in spec["paths"],
          "HTTP：OpenAPI 暴露 POST /api/recover/resume")

    with open(rp_fixture / "tail.bin", "rb") as tf:
        r = client.post(
            "/api/recover/resume",
            data={"job_id": rp_old_id, "offset": str(len(rp_old))},
            files={"tail": ("tail.bin", tf, "application/octet-stream")},
        )
    check(r.status_code == 200,
          f"HTTP：POST /api/recover/resume 200（{r.status_code} {r.text[:500]}）")
    rp_new = r.json()
    rp_new_id = rp_new["job_id"]
    check(rp_new_id != rp_old_id and len(rp_new_id) == 32,
          "HTTP 续传：返回全新 32 位 hex 任务号")
    check(rp_new["download_url"] == f"/downloads/{rp_new_id}/recovered.zip",
          "HTTP 续传：返回新任务下载地址")
    check(rp_new["resume"] is not None
          and rp_new["resume"]["source_job_id"] == rp_old_id
          and rp_new["resume"]["offset"] == len(rp_old)
          and rp_new["resume"]["concatenated_size"] == len(rp_full),
          "HTTP 续传：响应 resume 血缘块记录旧任务/偏移/拼接大小")
    check(rp_new["archive"]["size"] == len(rp_full)
          and len(rp_new["archive"]["sha256"]) == 64,
          "HTTP 续传：archive 元数据描述拼接整包")
    check(rp_new["summary"]["recovered"] == 6
          and rp_new["summary"]["rescan"] == 0
          and rp_new["scan"]["status"] == "completed",
          f"HTTP 续传：6 页全恢复（summary={rp_new['summary']}）")

    r = client.get(rp_new["download_url"])
    check(r.status_code == 200 and r.content[:2] == b"PK",
          "HTTP 续传：新下载地址可取结果 ZIP")
    with zipfile.ZipFile(io.BytesIO(r.content)) as zf:
        check(zf.testzip() is None
              and sorted(zf.namelist()) == sorted(PAGE_NAMES),
              "HTTP 续传：新 ZIP 完整且含 6 页")
        for n in PAGE_NAMES:
            check(zf.read(n) == rp_pages[n], f"HTTP 续传：新 ZIP 页内容 {n} 正确")
    r = client.get(f"/api/jobs/{rp_new_id}")
    check(r.status_code == 200
          and r.json()["resume"]["source_job_id"] == rp_old_id,
          "HTTP 续传：GET 新任务结果可复查且带血缘")

    # 旧报告 / 旧恢复包：响应与磁盘均原样
    check(client.get(f"/api/jobs/{rp_old_id}").content == rp_old_job_json,
          "HTTP 续传后：GET 旧任务 JSON 与续传前一致")
    check(client.get(rp_old_job["download_url"]).content == rp_old_zip_bytes,
          "HTTP 续传后：旧恢复包下载字节与续传前一致")
    check((jobs_root / rp_old_id / "result.json").read_bytes() == rp_old_disk_result
          and (jobs_root / rp_old_id / "recovered.zip").read_bytes() == rp_old_disk_zip,
          "HTTP 续传后：旧任务目录 result.json/recovered.zip 磁盘字节不变")
    check((jobs_root / rp_new_id / "result.json").is_file()
          and (jobs_root / rp_new_id / "tail.bin").is_file(),
          "HTTP 续传：新任务目录落盘 result.json 与 tail.bin")

    # 偏移不符 -> 400（且不产生新任务目录）
    jobs_before = {p.name for p in jobs_root.iterdir() if p.is_dir()}
    with open(rp_fixture / "tail.bin", "rb") as tf:
        r = client.post(
            "/api/recover/resume",
            data={"job_id": rp_old_id, "offset": str(len(rp_old) - 1)},
            files={"tail": ("tail.bin", tf, "application/octet-stream")},
        )
    check(r.status_code == 400 and "不符" in r.json().get("detail", ""),
          f"HTTP 续传：偏移≠旧包字节数 -> 400（实际 {r.status_code}）")
    jobs_after = {p.name for p in jobs_root.iterdir() if p.is_dir()}
    check(jobs_before == jobs_after, "HTTP 续传：偏移被拒时不创建新任务目录")
    r = client.post(
        "/api/recover/resume",
        data={"job_id": rp_old_id, "offset": str(rp_old_job["scan"]["stop_offset"])},
        files={"tail": ("tail.bin", rp_tail, "application/octet-stream")},
    )
    check(r.status_code == 400,
          "HTTP 续传：误把 scan.stop_offset 当 offset 也被 400 拒绝")

    # 旧任务不存在 / 号格式非法 / 缺参
    r = client.post(
        "/api/recover/resume",
        data={"job_id": "0" * 32, "offset": str(len(rp_old))},
        files={"tail": ("tail.bin", rp_tail, "application/octet-stream")},
    )
    check(r.status_code == 404, "HTTP 续传：未知旧任务 -> 404")
    r = client.post(
        "/api/recover/resume",
        data={"job_id": "not-a-job", "offset": "1"},
        files={"tail": ("tail.bin", b"x", "application/octet-stream")},
    )
    check(r.status_code == 404, "HTTP 续传：非法任务号 -> 404")
    r = client.post("/api/recover/resume",
                    data={"job_id": rp_old_id, "offset": str(len(rp_old))})
    check(r.status_code == 400, "HTTP 续传：缺少尾段文件 -> 400")
    r = client.post("/api/recover/resume",
                    data={"job_id": rp_old_id},
                    files={"tail": ("tail.bin", rp_tail, "application/octet-stream")})
    check(r.status_code == 400, "HTTP 续传：缺少 offset -> 400")

    # 同一 /api/recover 携带 job_id 分流；别名 /api/resume + old_job_id/start_offset/tail_file
    r = client.post(
        "/api/recover",
        data={"job_id": rp_old_id, "offset": str(len(rp_old))},
        files={"file": ("tail.bin", rp_tail, "application/octet-stream")},
    )
    check(r.status_code == 200
          and r.json()["job_id"] != rp_old_id
          and r.json()["summary"]["recovered"] == 6,
          f"HTTP 续传：POST /api/recover 带 job_id 分流成功（{r.status_code}）")
    r = client.post(
        "/api/resume",
        data={"old_job_id": rp_old_id, "start_offset": str(len(rp_old))},
        files={"tail_file": ("tail.bin", rp_tail, "application/octet-stream")},
    )
    check(r.status_code == 200
          and r.json()["resume"]["source_job_id"] == rp_old_id
          and r.json()["summary"]["recovered"] == 6,
          f"HTTP 续传：/api/resume 别名 + 兼容字段名成功（{r.status_code}）")

    # 重名在尾段（后一条截断）经 HTTP：原找回页转补扫，旧包链接仍取旧内容
    d1 = rp_pages["page_001.png"]
    d2_first = rp_pages["page_002.png"]
    d3 = rp_pages["page_003.png"]
    d2_second = make_png(rgb=(20, 200, 120), seed=99)
    hd, md = build_zip_bytes([
        ("page_001.png", d1, 8),
        ("page_002.png", d2_first, 0),
        ("page_003.png", d3, 8),
    ])
    hl = hd[:md[2]["end_offset"]]
    cd = md[2]["data_offset"] + md[2]["compressed_size"] // 2
    od_bytes = hl[:cd]
    dp, mdp = build_zip_bytes([("page_002.png", d2_second, 8)])
    dup_part = dp[:mdp[0]["data_offset"] + mdp[0]["compressed_size"] // 2]
    td_bytes = hl[cd:] + dup_part
    names_d = ["page_001.png", "page_002.png", "page_003.png"]
    r = client.post(
        "/api/recover",
        files={"file": ("dup-tail-old.zip", od_bytes, "application/zip")},
        data={"expected_pages": json.dumps(names_d)},
    )
    check(r.status_code == 200, "HTTP 续传重名夹具：旧包提交 200")
    d_old = r.json()
    d_old_id = d_old["job_id"]
    d_old_zip_before = client.get(d_old["download_url"]).content
    r = client.post(
        "/api/recover/resume",
        data={"job_id": d_old_id, "offset": str(len(od_bytes))},
        files={"tail": ("dup-tail.bin", td_bytes, "application/octet-stream")},
    )
    check(r.status_code == 200, f"HTTP 续传重名：续传 200（{r.text[:400]}）")
    d_new = r.json()
    check([p["name"] for p in d_new["recovered"]]
          == ["page_001.png", "page_003.png"],
          "HTTP 续传重名：page_002 从恢复列表移除")
    d_item = next(i for i in d_new["rescan_list"] if i["name"] == "page_002.png")
    check(d_item["reason"] == "duplicate_name"
          and [o["verification"] for o in d_item["occurrences"]]
          == ["ok", "truncated_data"],
          "HTTP 续传重名：补扫清单为 duplicate_name 且后一条仍截断")
    d_new_zip = client.get(d_new["download_url"]).content
    with zipfile.ZipFile(io.BytesIO(d_new_zip)) as zf:
        check("page_002.png" not in zf.namelist(),
              "HTTP 续传重名：新 ZIP 不含 page_002")
    d_old_zip_after = client.get(d_old["download_url"]).content
    check(d_old_zip_after == d_old_zip_before,
          "HTTP 续传重名：旧恢复包下载字节不变")
    with zipfile.ZipFile(io.BytesIO(d_old_zip_after)) as zf:
        check(zf.read("page_002.png") == d2_first
              and zf.testzip() is None,
              "HTTP 续传重名：旧恢复包仍含当初找回的第一份 page_002")


# ---------------------------------------------------------------------------
# 交付目录中的样例复核
# ---------------------------------------------------------------------------

def run_repo_samples_check() -> None:
    section("5. 仓库 samples/ 交付样例复核")
    repo_samples = ROOT / "samples"
    mapping_path = repo_samples / "expected_pages.json"
    if not mapping_path.exists():
        print("  SKIP samples/ 尚未生成（先运行 python3 scripts/make_samples.py）")
        return
    mapping = json.loads(mapping_path.read_text("utf-8"))
    tmp = Path(tempfile.mkdtemp(prefix="selftest-repo-"))

    res = recover_package(str(repo_samples / "good_scan.zip"),
                           mapping["good_scan.zip"], tmp / "good.zip")
    check(res["summary"]["recovered"] == 6 and res["summary"]["rescan"] == 0,
          "交付样例 good_scan.zip 符合预期")

    res = recover_package(str(repo_samples / "truncated_scan.zip"),
                         mapping["truncated_scan.zip"], tmp / "trunc.zip")
    check(res["scan"]["status"] == "stopped"
          and res["scan"]["reason"] == "truncated_data"
          and res["summary"]["recovered"] == 4
          and res["summary"]["rescan"] == 2,
          "交付样例 truncated_scan.zip 符合预期（4 恢复 / 2 补扫 / 偏移停止）")

    res = recover_package(str(repo_samples / "duplicate_names.zip"),
                         mapping["duplicate_names.zip"], tmp / "dup.zip")
    check(res["summary"]["recovered"] == 3
          and res["rescan_list"][0]["reason"] == "duplicate_name",
          "交付样例 duplicate_names.zip 符合预期（重名补扫）")

    res = recover_package(str(repo_samples / "bad_crc.zip"),
                          mapping["bad_crc.zip"], tmp / "crc.zip")
    check(res["summary"]["recovered"] == 3
          and res["rescan_list"][0]["reason"] == "crc_mismatch",
          "交付样例 bad_crc.zip 符合预期（CRC 坏页补扫）")

    res = recover_package(str(repo_samples / "no_central_dir.zip"),
                         mapping["no_central_dir.zip"], tmp / "nocd.zip")
    check(res["summary"]["recovered"] == 4 and res["summary"]["rescan"] == 0
          and res["scan"]["reason"] == "eof_after_local_entries",
          "交付样例 no_central_dir.zip 符合预期（无中央目录全恢复）")


# ---------------------------------------------------------------------------
# 内存缩放
# ---------------------------------------------------------------------------

def run_memory_scaling(tmp: Path) -> None:
    section("6. 内存不随单页大小增长（独立子进程峰值 RSS 对比）")
    sizes = [16, 96]
    hwm: dict[int, int] = {}
    for mib in sizes:
        proc = subprocess.run(
            [sys.executable, str(Path(__file__).resolve()),
             "--memory-probe", str(mib)],
            capture_output=True, text=True, cwd=str(ROOT),
        )
        if proc.returncode != 0:
            print(proc.stdout)
            print(proc.stderr)
            check(False, f"内存探针 {mib}MiB 子进程成功")
            return
        markers = [ln for ln in proc.stdout.splitlines()
                   if ln.startswith("MEM_PROBE_RSS")]
        if not markers:
            print("探针 stdout:", proc.stdout)
            print("探针 stderr:", proc.stderr)
            check(False, f"内存探针 {mib}MiB 输出 RSS 标记")
            return
        fields = dict(tok.split("=", 1) for tok in markers[-1].split()
                      if "=" in tok)
        hwm[mib] = int(fields.get("hwm_kb", "-1"))
        print(f"  {mib:>3d} MiB 单页 -> 探针自身 RSS 高水位 VmHWM "
              f"{hwm[mib] / 1024:.1f} MiB（rusage={fields.get('rusage_kb')} KiB）")

    hwm_big = hwm[96]
    hwm_small = hwm[16]
    if hwm_big <= 0 or hwm_small <= 0:
        check(False, "未能取得 VmHWM 指标（仅支持 Linux 容器/宿主）")
        return
    delta_kb = hwm_big - hwm_small
    check(hwm_big < 150 * 1024,
          f"96 MiB 单页下进程 RSS 高水位 {hwm_big / 1024:.1f} MiB < 150 MiB"
          "（无整页驻留）")
    check(delta_kb < 48 * 1024,
          f"页大小 16->96 MiB（6 倍）时 RSS 高水位增量 {delta_kb / 1024:.1f} "
          "MiB < 48 MiB（内存不随单页大小线性增长）")


def main() -> int:
    if len(sys.argv) >= 3 and sys.argv[1] == "--memory-probe":
        return memory_probe(int(sys.argv[2]),
                            Path(tempfile.mkdtemp(prefix="mem-probe-")))

    tmp = Path(tempfile.mkdtemp(prefix="scan-selftest-"))
    samples_dir = tmp / "samples"
    print(f"临时目录: {tmp}")

    run_core_tests(samples_dir, tmp)
    run_resume_core_tests(tmp)
    run_http_tests(samples_dir, tmp)
    run_repo_samples_check()
    run_memory_scaling(tmp)

    section(f"自测结果：{CHECKS - len(FAILURES)}/{CHECKS} 项通过")
    if FAILURES:
        print("失败项：")
        for msg in FAILURES:
            print("  - " + msg)
        return 1
    print("全部自测通过 ✅")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
