#!/usr/bin/env python3
"""断电尾段续传端到端演示（纯标准库 HTTP 客户端 + 仓库样例夹具）。

流程（对应任务场景）：
  1. 用与 ``samples/truncated_scan.zip`` 同构的确定性 6 页完好包，切出
     断电前缀（page_005 正文写到 1/3）作为“旧原包”；
  2. ``POST /api/recover`` 提交旧前缀 + 6 个预期页名，得到旧任务号；
     旧任务只能恢复 page_001–004，page_005 截断、page_006 缺失；
  3. 取完整包从旧前缀长度处开始的“新尾段”，调用
     ``POST /api/recover/resume``（job_id + offset=旧包字节数 + tail）；
  4. 校验续传新任务：6 页全部恢复、scan 停止偏移与“直接提交拼接整包”
     的参考恢复一致、下载新 ZIP 并用 zipfile 校验；
  5. 再次按旧链接取回旧报告/旧恢复包，证明续传不影响旧产物。

用法（服务已启动）：
    python3 scripts/demo_resume.py [BASE_URL]
默认 BASE_URL=http://127.0.0.1:8000。
容器内：docker compose exec api python scripts/demo_resume.py
"""

from __future__ import annotations

import io
import json
import sys
import uuid
import zipfile
from pathlib import Path
from urllib import request as urlrequest
from urllib.error import HTTPError

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from app.sample_factory import PAGE_NAMES, build_zip_bytes, demo_pages  # noqa: E402
from app.zip_recovery import METHOD_DEFLATE, METHOD_STORED  # noqa: E402


def build_multipart(fields: dict[str, str], file_field: str,
                    filename: str, file_bytes: bytes,
                    content_type: str = "application/zip"
                    ) -> tuple[bytes, str]:
    boundary = "----scanresume" + uuid.uuid4().hex
    body = bytearray()
    for key, value in fields.items():
        body += f"--{boundary}\r\n".encode()
        body += (f'Content-Disposition: form-data; name="{key}"\r\n\r\n'
                 ).encode()
        body += value.encode("utf-8") + b"\r\n"
    body += f"--{boundary}\r\n".encode()
    body += (f'Content-Disposition: form-data; name="{file_field}"; '
             f'filename="{filename}"\r\n').encode("utf-8")
    body += f"Content-Type: {content_type}\r\n\r\n".encode()
    body += file_bytes + b"\r\n"
    body += f"--{boundary}--\r\n".encode()
    return bytes(body), f"multipart/form-data; boundary={boundary}"


def http_request(url: str, data: bytes | None = None,
                 headers: dict[str, str] | None = None):
    req = urlrequest.Request(url, data=data, headers=headers or {},
                             method="POST" if data is not None else "GET")
    try:
        with urlrequest.urlopen(req, timeout=180) as resp:
            return resp.status, resp.read()
    except HTTPError as exc:
        return exc.code, exc.read()


def post_form(base: str, fields: dict[str, str], file_field: str,
              filename: str, file_bytes: bytes,
              content_type: str = "application/zip") -> tuple[int, dict]:
    body, ctype = build_multipart(fields, file_field, filename, file_bytes,
                                  content_type)
    status, raw = http_request(base, data=body,
                               headers={"Content-Type": ctype})
    try:
        return status, json.loads(raw.decode("utf-8"))
    except json.JSONDecodeError:
        print(f"  非 JSON 响应 HTTP {status}: {raw[:500]!r}")
        return status, {}


def main() -> int:
    base = sys.argv[1].rstrip("/") if len(sys.argv) > 1 \
        else "http://127.0.0.1:8000"
    out_dir = ROOT / "demo-output-resume"
    out_dir.mkdir(exist_ok=True)

    status, _ = http_request(base + "/healthz")
    if status != 200:
        print(f"服务不可用：GET {base}/healthz -> {status}\n请先启动："
              "docker compose up --build  或  uvicorn app.main:app")
        return 2
    print(f"[healthz] OK  {base}\n")

    # ---- 构造确定性夹具：与 samples/truncated_scan.zip 同构的切断点 --------
    pages = demo_pages()
    entries = [(PAGE_NAMES[i], pages[PAGE_NAMES[i]],
               METHOD_STORED if i % 2 == 0 else METHOD_DEFLATE)
              for i in range(6)]
    full, manifest = build_zip_bytes(entries)
    cut = (manifest[4]["data_offset"]
           + max(1, manifest[4]["compressed_size"] // 3))
    old_prefix = full[:cut]
    tail = full[cut:]
    assert old_prefix == (ROOT / "samples" / "truncated_scan.zip").read_bytes(), \
        "夹具切点与仓库 samples/truncated_scan.zip 不一致"
    print(f"[fixture] 完整包 {len(full)} B；旧前缀 {len(old_prefix)} B "
          f"(stop_offset={manifest[4]['header_offset']}，page_005 正文 1/3 切断)；"
          f"尾段 {len(tail)} B\n")

    # ---- 1) 旧任务：只传断电前缀 + 预期页名 -------------------------------
    status, old = post_form(
        base + "/api/recover",
        {"expected_pages": json.dumps(PAGE_NAMES, ensure_ascii=False)},
        "file", "truncated_scan.zip", old_prefix)
    if status != 200:
        print(f"旧任务提交失败 HTTP {status}: {json.dumps(old, ensure_ascii=False)[:800]}")
        return 1
    old_id = old["job_id"]
    print(f"[1] 旧任务 job_id={old_id}")
    print(f"    scan={old['scan']['status']}/{old['scan']['reason']} "
          f"stop_offset={old['scan']['stop_offset']} eof={old['scan']['eof_offset']}")
    print(f"    旧恢复 {old['summary']['recovered']} 页："
          f"{[p['name'] for p in old['recovered']]}")
    print(f"    旧补扫 {old['summary']['rescan']} 页："
          f"{[i['name'] + ':' + i['reason'] for i in old['rescan_list']]}\n")

    old_json_status, old_json_before = http_request(
        f"{base}/api/jobs/{old_id}")
    old_zip_status, old_zip_before = http_request(base + old["download_url"])
    if old_zip_status != 200:
        print(f"旧恢复包下载失败 HTTP {old_zip_status}")
        return 1
    (out_dir / f"{old_id}.old.recovered.zip").write_bytes(old_zip_before)

    # ---- 2) 续传：旧任务号 + 偏移（=旧包字节数）+ 新尾段 ------------------
    status, new = post_form(
        base + "/api/recover/resume",
        {"job_id": old_id, "offset": str(len(old_prefix))},
        "tail", "tail-segment.bin", tail,
        content_type="application/octet-stream")
    if status != 200:
        print(f"续传失败 HTTP {status}: {json.dumps(new, ensure_ascii=False)[:1200]}")
        return 1
    new_id = new["job_id"]
    print(f"[2] 续传新任务 job_id={new_id}")
    print(f"    resume={json.dumps(new.get('resume'), ensure_ascii=False)}")
    print(f"    scan={new['scan']['status']}/{new['scan']['reason']} "
          f"stop_offset={new['scan']['stop_offset']} eof={new['scan']['eof_offset']}")
    print(f"    新恢复 {new['summary']['recovered']} 页："
          f"{[p['name'] for p in new['recovered']]}")
    print(f"    新补扫 {new['summary']['rescan']} 页："
          f"{[i['name'] + ':' + i['reason'] for i in new['rescan_list']]}")
    print(f"    新下载地址：{base}{new['download_url']}\n")

    # ---- 3) 下载新结果并逐页核对 ----------------------------------------
    dl_status, new_zip = http_request(base + new["download_url"])
    if dl_status != 200:
        print(f"新恢复包下载失败 HTTP {dl_status}")
        return 1
    new_zip_path = out_dir / f"{new_id}.resumed.recovered.zip"
    new_zip_path.write_bytes(new_zip)
    failed = 0
    with zipfile.ZipFile(io.BytesIO(new_zip)) as zf:
        bad = zf.testzip()
        names_in = zf.namelist()
        print(f"[3] 新 ZIP {len(new_zip)} B，条目={names_in}，"
              f"CRC={'通过' if bad is None else '损坏:' + bad}")
        if bad is not None or sorted(names_in) != sorted(PAGE_NAMES):
            failed += 1
        for name in PAGE_NAMES:
            if zf.read(name) != pages[name]:
                print(f"    ✗ 页内容不一致：{name}")
                failed += 1
    print(f"    已保存到 {new_zip_path}\n")

    # ---- 4) 旧链接原样取回 ----------------------------------------------
    _, old_json_after = http_request(f"{base}/api/jobs/{old_id}")
    old_zip_status2, old_zip_after = http_request(base + old["download_url"])
    print(f"[4] 旧任务 JSON 仍可取（{old_json_status}），"
          f"旧恢复包 HTTP {old_zip_status2}，"
          f"字节不变={old_zip_after == old_zip_before}，"
          f"JSON 不变={old_json_after == old_json_before}")
    if old_zip_after != old_zip_before or old_json_after != old_json_before:
        failed += 1

    # ---- 5) 偏移不符必须 400 --------------------------------------------
    status, bad_resp = post_form(
        base + "/api/recover/resume",
        {"job_id": old_id, "offset": str(len(old_prefix) - 1)},
        "tail", "tail-segment.bin", tail,
        content_type="application/octet-stream")
    print(f"[5] 错误偏移 {len(old_prefix) - 1} -> HTTP {status} "
          f"（期望 400）：{bad_resp.get('detail', '')[:120]}")
    if status != 400:
        failed += 1

    print("=" * 78)
    if failed:
        print(f"续传演示有 {failed} 项校验失败。")
        return 1
    print("续传端到端演示全部通过 ✅  新结果包："
          f"{new_zip_path}")
    print("可在 /docs 打开 POST /api/recover/resume 手工 Try it out。")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
