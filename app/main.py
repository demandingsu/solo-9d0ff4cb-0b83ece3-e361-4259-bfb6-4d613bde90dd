"""FastAPI 入口：接收断电 ZIP 原包与预期页名，返回恢复 ZIP 与补扫清单。

运行（本地开发）：
    uvicorn app.main:app --host 0.0.0.0 --port 8000
容器中由 docker-compose / Dockerfile 以同样命令启动。
交互式文档：http://localhost:8000/docs
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import uuid
from pathlib import Path

from fastapi import FastAPI, File, Form, HTTPException, UploadFile
from fastapi.openapi.docs import get_swagger_ui_html
from fastapi.responses import FileResponse, HTMLResponse
from fastapi.staticfiles import StaticFiles

from .schemas import RecoverResponse
from .zip_recovery import (
    DEFAULT_CHUNK_SIZE,
    ResumeOffsetMismatch,
    recover_package,
    resume_package,
)

BASE_DIR = Path(__file__).resolve().parent.parent
APP_DIR = Path(__file__).resolve().parent
STATIC_DIR = APP_DIR / "static"
DATA_DIR = Path(os.environ.get("RECOVERY_DATA_DIR", str(BASE_DIR / "data")))
SAMPLES_DIR = Path(os.environ.get("SAMPLES_DIR", str(BASE_DIR / "samples")))
DATA_DIR.mkdir(parents=True, exist_ok=True)

JOB_ID_RE = re.compile(r"^[0-9a-f]{32}$")

app = FastAPI(
    title="扫描页断电恢复服务",
    version="1.0.0",
    # 关闭默认 /docs（其 Swagger 资源走 CDN），改为下方本地托管版本
    docs_url=None,
    description=(
        "扫描机断电后，从未写完的 ZIP 中按本地文件头顺序恢复扫描页。\n\n"
        "**能力**\n"
        "- 不依赖中央目录，直接扫描 `PK\\x03\\x04` 本地头并逐条 CRC32/尺寸核验；\n"
        "- 仅支持未加密、Stored/Deflate、头内带 CRC32 与尺寸、非 ZIP64 条目；\n"
        "- 截断/无法定界时停止扫描并报告字节偏移；\n"
        "- 预期页重名时（即使一份完好）一律进入补扫清单；\n"
        "- 仅把唯一匹配且校验通过的预期页流式装入新 ZIP；\n"
        "- 分块流式处理，内存不随单页大小增长；\n"
        "- **断电尾段续传**：`POST /api/recover/resume` 提交旧任务号、"
        "起始偏移（须等于旧原包字节数）与新尾段，沿用旧预期页，"
        "结果与“旧包+尾段拼接整包”恢复完全一致；旧任务报告与旧恢复包"
        "始终按原链接保留。\n\n"
        "**演示样例**见 `/samples/`（good_scan.zip、truncated_scan.zip、"
        "duplicate_names.zip、bad_crc.zip、no_central_dir.zip），"
        "预期页名见 `/samples/expected_pages.json`。"
    ),
)

if SAMPLES_DIR.is_dir():
    app.mount(
        "/samples",
        StaticFiles(directory=str(SAMPLES_DIR), html=True),
        name="samples",
    )

# 本地托管 Swagger UI 静态资源，保证 /docs 在无外网环境也能渲染
app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")


@app.get("/docs", include_in_schema=False)
async def custom_swagger_ui_html() -> HTMLResponse:
    return get_swagger_ui_html(
        openapi_url=app.openapi_url or "/openapi.json",
        title=f"{app.title} · Swagger UI",
        swagger_js_url="/static/swagger/swagger-ui-bundle.js",
        swagger_css_url="/static/swagger/swagger-ui.css",
    )


LANDING_HTML = """<!doctype html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>扫描页断电恢复服务</title>
<style>
  :root { color-scheme: light; }
  body { font-family: -apple-system, "Segoe UI", "PingFang SC", "Microsoft YaHei", sans-serif;
         margin: 0; background: #f4f6fa; color: #1f2937; line-height: 1.7; }
  .wrap { max-width: 960px; margin: 0 auto; padding: 32px 20px 64px; }
  h1 { font-size: 28px; margin: 0 0 8px; }
  .sub { color: #4b5563; margin-bottom: 24px; }
  .card { background: #fff; border: 1px solid #e5e7eb; border-radius: 12px;
          padding: 20px 24px; margin: 18px 0; box-shadow: 0 1px 2px rgba(0,0,0,.04); }
  h2 { font-size: 19px; margin: 0 0 12px; }
  a.btn { display: inline-block; background: #2563eb; color: #fff !important;
          padding: 10px 18px; border-radius: 8px; text-decoration: none;
          font-weight: 600; margin-right: 10px; }
  a.btn.secondary { background: #374151; }
  table { border-collapse: collapse; width: 100%; font-size: 14px; }
  th, td { border: 1px solid #e5e7eb; padding: 8px 10px; text-align: left; vertical-align: top; }
  th { background: #f9fafb; }
  code, pre { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; }
  code { background: #eef2ff; padding: 1px 6px; border-radius: 4px; font-size: 13px; }
  pre { background: #0f172a; color: #e2e8f0; padding: 14px 16px; border-radius: 8px;
        overflow-x: auto; font-size: 13px; }
  .tag { display: inline-block; padding: 1px 8px; border-radius: 999px; font-size: 12px;
         font-weight: 600; }
  .ok { background: #dcfce7; color: #166534; }
  .warn { background: #fef9c3; color: #854d0e; }
  .bad { background: #fee2e2; color: #991b1b; }
  ul { margin: 8px 0; padding-left: 22px; }
</style>
</head>
<body>
<div class="wrap">
  <h1>🖨️ 扫描页断电恢复服务</h1>
  <div class="sub">从断电时未写完的 ZIP 中找回扫描页：顺序扫描本地头、CRC32 核验、重名页转补扫、合格页打包下载。</div>

  <p>
    <a class="btn" href="/docs" target="_blank">打开 /docs 交互式演示（Swagger）</a>
    <a class="btn secondary" href="/redoc" target="_blank">/redoc 文档</a>
    <a class="btn secondary" href="/healthz">健康检查</a>
  </p>

  <div class="card">
    <h2>在 /docs 中演示的步骤</h2>
    <ol>
      <li>先从下表下载一个样例包到本机（容器内也可直接用 <code>scripts/demo_api.py</code>）。</li>
      <li>打开 <a href="/docs" target="_blank"><code>/docs</code></a>，找到 <code>POST /api/recover</code>，点 <b>Try it out</b>。</li>
      <li><code>file</code> 选择下载的样例 ZIP；<code>expected_pages</code> 填入该样例的预期页名
          （JSON 数组，例如 <code>["page_001.png","page_002.png"]</code>，也可每行一个）。</li>
      <li>执行后查看响应中的 <code>download_url</code>（结果新 ZIP）与 <code>rescan_list</code>（补扫清单）、
          <code>scan.stop_offset</code>（停止字节偏移）。</li>
      <li>用浏览器打开 <code>download_url</code> 下载恢复包，解压核对页数。</li>
    </ol>
  </div>

  <div class="card">
    <h2>随附样例包（<code>/samples/</code>）</h2>
    <table>
      <tr><th>样例</th><th>情形</th><th>预期结果</th></tr>
      <tr>
        <td><a href="/samples/good_scan.zip">good_scan.zip</a><br>
            <small><a href="/samples/expected_pages.json">expected_pages.json</a></small></td>
        <td>完好包，6 页，Stored/Deflate 混合，含中央目录</td>
        <td><span class="tag ok">6 页全部恢复</span> 补扫清单为空</td>
      </tr>
      <tr>
        <td><a href="/samples/truncated_scan.zip">truncated_scan.zip</a></td>
        <td>写到 page_005 数据中途断电；page_006 未写入，中央目录缺失</td>
        <td><span class="tag ok">page_001–004 恢复</span>
            <span class="tag bad">page_005 截断 / page_006 缺失 → 补扫</span>
            <br>响应含 <code>stop_offset</code> 与 <code>stop_reason=truncated_data</code></td>
      </tr>
      <tr>
        <td><a href="/samples/duplicate_names.zip">duplicate_names.zip</a></td>
        <td><code>page_002.png</code> 重名两份且都 CRC 完好</td>
        <td><span class="tag ok">page_001/003/004 恢复</span>
            <span class="tag warn">page_002 重名 → 必须补扫</span></td>
      </tr>
      <tr>
        <td><a href="/samples/bad_crc.zip">bad_crc.zip</a></td>
        <td>page_003 数据区一个字节损坏（长度边界仍完整）</td>
        <td><span class="tag ok">其余 3 页恢复</span>
            <span class="tag bad">page_003 CRC 不符 → 补扫</span>，扫描继续完成</td>
      </tr>
      <tr>
        <td><a href="/samples/no_central_dir.zip">no_central_dir.zip</a></td>
        <td>4 个本地条目完整，但中央目录/EOCD 被截掉</td>
        <td><span class="tag ok">4 页全部恢复</span>，证明不依赖中央目录</td>
      </tr>
    </table>
  </div>

  <div class="card">
    <h2>🔗 断电尾段续传（<code>POST /api/recover/resume</code>）</h2>
    <p>尾段补传到机房后无需重传整包、也无需重验前面的完整页：提交
       <b>旧任务号 <code>job_id</code></b>、<b>起始字节偏移 <code>offset</code></b>
       （必须恰好等于旧原包字节数，不是 <code>stop_offset</code>）和新尾段
       <code>tail</code>，服务沿用旧任务的预期页名，只从旧停止边界续扫，
       结果与「旧包 + 尾段」拼接整包恢复完全一致，并返回<b>新任务号与新下载地址</b>。</p>
    <pre>curl -sS -X POST http://localhost:8000/api/recover/resume \\
  -F "job_id=&lt;old_job_id&gt;" \\
  -F "offset=169618" \\
  -F "tail=@tail-segment.bin;type=application/octet-stream"</pre>
    <ul>
      <li>支持旧包截在<b>条目头</b>（签名/固定字段/文件名）或<b>条目正文</b>；输入画像不变（未加密、头带 CRC32/尺寸、非 ZIP64、Stored/Deflate）。</li>
      <li>偏移与旧原包字节数不符 → <span class="tag bad">400 拒绝</span>；旧任务不存在 → 404。</li>
      <li>尾段中出现<b>另一条同名记录</b>时，原先找回的页自动改为 <code>duplicate_name</code> 补扫——即使后一条正文仍截断。</li>
      <li>续扫不重读旧包已验完条目的正文（8 MiB 前缀夹具实测只读旧包 142 字节）。</li>
      <li>无论续传成功与否，<b>旧报告与旧恢复包仍按原链接原样取回</b>；续传产物落在新任务目录。</li>
      <li>也可直接在 <code>POST /api/recover</code> 表单里带 <code>job_id</code> 分流；端到端演示：<code>python3 scripts/demo_resume.py</code>（或 <code>bash scripts/demo_resume.sh</code>）。</li>
    </ul>
  </div>

  <div class="card">
    <h2>命令行示例</h2>
    <pre>curl -sS -X POST http://localhost:8000/api/recover \\
  -F "file=@samples/truncated_scan.zip" \\
  -F 'expected_pages=["page_001.png","page_002.png","page_003.png","page_004.png","page_005.png","page_006.png"]' \\
  | python3 -m json.tool</pre>
    <p>然后下载结果包：</p>
    <pre>curl -sS -OJ http://localhost:8000/downloads/&lt;job_id&gt;/recovered.zip</pre>
    <p>或在宿主机运行全自动演示：<code>bash scripts/demo_api.sh</code>（需 curl）；
       无 curl 时用 <code>python3 scripts/demo_api.py</code>（纯标准库）。</p>
  </div>

  <div class="card">
    <h2>恢复规则速览</h2>
    <ul>
      <li>只接受：未加密、Stored(0)/Deflate(8)、<b>本地头内带 CRC32 与尺寸</b>（bit3=0）、非 ZIP64。</li>
      <li>每个条目按头内声明尺寸定界，分块流式 CRC32 / 增量解压；内存占用与单页大小无关。</li>
      <li>遇到截断或签名无法定界：立即停止扫描，报告 <code>scan.stop_offset</code> 等偏移字段。</li>
      <li>预期页在包内<b>重名</b>（≥2 个同名条目）：即使一份校验完好，也放入补扫清单，不打进结果 ZIP。</li>
      <li>仅“唯一匹配 + CRC/尺寸通过”的预期页进入新 ZIP；缺页、坏页、重名页均进入 <code>rescan_list</code>。</li>
      <li><b>尾段续传</b>走 <code>POST /api/recover/resume</code>：偏移须等于旧原包字节数；沿用旧预期页；与拼接整包恢复等价；旧任务链接永久保留。</li>
    </ul>
  </div>
</div>
</body>
</html>
"""


def _job_dir(job_id: str) -> Path:
    if not JOB_ID_RE.fullmatch(job_id):
        raise HTTPException(status_code=404, detail="任务不存在")
    return DATA_DIR / job_id


async def _spool_upload(upload: UploadFile, dest: Path) -> tuple[int, str]:
    """把上传文件分块落盘到 ``dest``，返回 ``(字节数, sha256 hex)``。"""
    sha256 = hashlib.sha256()
    total_size = 0
    dest.parent.mkdir(parents=True, exist_ok=True)
    try:
        with open(dest, "wb") as out_f:
            while True:
                chunk = await upload.read(DEFAULT_CHUNK_SIZE)
                if not chunk:
                    break
                out_f.write(chunk)
                sha256.update(chunk)
                total_size += len(chunk)
    finally:
        await upload.close()
    return total_size, sha256.hexdigest()


@app.get("/healthz", summary="健康检查")
def healthz() -> dict:
    return {"status": "ok", "service": "scan-zip-recovery", "version": app.version}


@app.get("/", response_class=HTMLResponse, include_in_schema=False)
def index() -> HTMLResponse:
    return HTMLResponse(LANDING_HTML)


async def _run_resume(job_id: str | None,
                      offset: int | None,
                      tail_upload: UploadFile | None) -> RecoverResponse:
    """续传公共处理：校验旧任务与偏移 -> 接收尾段 -> 拼接等价恢复 ->
    落盘为**新任务**。旧任务目录只读，其 result.json / recovered.zip
    永远按原链接保留。``offset`` 与 ``tail_upload`` 由路由层从兼容字段名
    中解析后传入。"""
    job_id = (job_id or "").strip()
    if not JOB_ID_RE.fullmatch(job_id or ""):
        raise HTTPException(
            status_code=404,
            detail="旧任务不存在或任务号格式非法（应为 POST /api/recover 返回的 32 位 hex job_id）。")

    if offset is None:
        raise HTTPException(
            status_code=400,
            detail="缺少起始字节偏移 offset：须提交尾段在完整原包中的起始偏移，"
                   "且该值必须等于旧原包字节数。")
    if offset < 0:
        raise HTTPException(status_code=400, detail="offset 不能为负数。")

    if tail_upload is None:
        raise HTTPException(
            status_code=400,
            detail="缺少新收到的尾段文件：请以 multipart 字段 tail 上传"
                   "（字段名 tail / tail_file / file 均可）。")

    old_dir = DATA_DIR / job_id
    old_result_path = old_dir / "result.json"
    old_input_path = old_dir / "input.zip"
    if not old_result_path.is_file():
        raise HTTPException(
            status_code=404,
            detail=f"旧任务 {job_id} 的结果不存在或已过期清理，无法续传。")
    if not old_input_path.is_file():
        raise HTTPException(
            status_code=409,
            detail=f"旧任务 {job_id} 的原包 input.zip 缺失，无法拼接尾段。")

    try:
        old_data = json.loads(old_result_path.read_text(encoding="utf-8"))
    except (json.JSONDecodeError, OSError) as exc:
        raise HTTPException(status_code=500,
                            detail=f"旧任务结果无法读取：{exc}") from exc

    old_size = old_input_path.stat().st_size
    if offset != old_size:
        old_archive_size = (old_data.get("archive") or {}).get("size")
        old_eof = (old_data.get("scan") or {}).get("eof_offset")
        raise HTTPException(
            status_code=400,
            detail=(
                f"续传起始偏移 {offset} 与旧原包字节数 {old_size} "
                f"不符，已拒绝续传。尾段必须从旧包末尾开始拼接，即 offset "
                f"恰好等于旧任务上传原包的总字节数（旧结果 archive.size="
                f"{old_archive_size}，scan.eof_offset={old_eof}；注意 "
                f"scan.stop_offset 是断电条目头偏移，不是尾段起始偏移）。"))

    new_job_id = uuid.uuid4().hex
    new_dir = DATA_DIR / new_job_id
    new_dir.mkdir(parents=True, exist_ok=False)
    tail_path = new_dir / "tail.bin"
    try:
        tail_size, _tail_sha = await _spool_upload(tail_upload, tail_path)
    except Exception as exc:  # 尾段落盘失败
        shutil.rmtree(new_dir, ignore_errors=True)
        raise HTTPException(status_code=400, detail=f"尾段接收失败：{exc}") from exc

    if tail_size == 0:
        shutil.rmtree(new_dir, ignore_errors=True)
        raise HTTPException(status_code=400,
                            detail="续传尾段为空（0 字节）；请上传新收到的尾段。")

    output_zip = new_dir / "recovered.zip"
    try:
        result = resume_package(
            old_result=old_data,
            old_input_path=old_input_path,
            tail=tail_path,
            offset=offset,
            output_zip_path=output_zip,
            old_recovered_zip_path=old_dir / "recovered.zip",
            chunk_size=DEFAULT_CHUNK_SIZE,
        )
    except ResumeOffsetMismatch as exc:
        # 理论上已在上面预检；核心层再校验一次（直接调用核心的场景同样生效）
        shutil.rmtree(new_dir, ignore_errors=True)
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except Exception as exc:
        # 保留现场以便排查；旧任务产物未被触碰
        (new_dir / "error.txt").write_text(
            f"{type(exc).__name__}: {exc}\n", encoding="utf-8")
        raise HTTPException(
            status_code=500,
            detail=f"续传处理失败（new_job_id={new_job_id}）："
                   f"{type(exc).__name__}: {exc}",
        ) from exc

    old_archive = old_data.get("archive") or {}
    result["job_id"] = new_job_id
    result["archive"] = {
        "filename": old_archive.get("filename") or "resumed-scan.zip",
        "size": result["resume"]["concatenated_size"],
        "sha256": result["resume"]["concat_sha256"],
    }
    result["download_url"] = f"/downloads/{new_job_id}/recovered.zip"
    for page in result["recovered"]:
        page["download_url"] = result["download_url"]

    (new_dir / "result.json").write_text(
        json.dumps(result, ensure_ascii=False, indent=2), encoding="utf-8")

    return RecoverResponse(**result)


@app.post(
    "/api/recover",
    response_model=RecoverResponse,
    summary="上传原包与预期页名执行恢复；携带 job_id/offset/尾段时走续传",
    responses={400: {"description": "上传为空 / 未提供预期页名 / 续传偏移不符"},
               404: {"description": "旧任务不存在"},
               409: {"description": "旧任务原包缺失"},
               500: {"description": "恢复处理内部错误"}},
)
async def recover(
    file: UploadFile | None = File(
        None, description="扫描机断电后留下的未写完 ZIP 原包；"
                          "续传模式下若未单独给 tail，也可用本字段传尾段"),
    expected_pages: list[str] = Form(
        default=[],
        description=(
            "预期页名。可重复填写多个字段；也可填一个 JSON 数组字符串 "
            "（如 [\"page_001.png\"]）或换行/逗号分隔的文本。"
            "续传模式（提供 job_id）下忽略本字段，沿用旧任务的预期页名。"
        ),
    ),
    job_id: str | None = Form(
        None, description="续传模式：旧任务号；提供后本端点进入续传流程"),
    old_job_id: str | None = Form(None, description="job_id 的兼容别名"),
    offset: int | None = Form(
        None, description="续传模式：尾段在完整原包中的起始字节偏移，"
                           "必须等于旧原包字节数"),
    start_offset: int | None = Form(None, description="offset 的兼容别名"),
    start_byte_offset: int | None = Form(
        None, description="offset 的兼容别名（起始字节偏移）"),
    tail: UploadFile | None = File(None, description="续传模式：新收到的尾段"),
    tail_file: UploadFile | None = File(None, description="tail 的兼容字段名"),
) -> RecoverResponse:
    # 续传入口 1：同一个 /api/recover，靠旧任务号分流
    if job_id or old_job_id:
        resolved_offset = (offset if offset is not None
                            else (start_offset if start_offset is not None
                                  else start_byte_offset))
        resolved_tail = tail or tail_file or file
        return await _run_resume(job_id or old_job_id, resolved_offset,
                                resolved_tail)

    # ---- 首次恢复：原包 + 预期页名 ----
    from .zip_recovery import normalize_expected_pages

    expected = normalize_expected_pages(expected_pages)
    if not expected:
        raise HTTPException(
            status_code=400,
            detail="未提供预期页名：请在 expected_pages 中至少给出一个页名"
                   "（JSON 数组、重复表单字段或换行分隔均可）。",
        )
    if file is None:
        raise HTTPException(
            status_code=400,
            detail="缺少上传的原包文件 file（multipart 字段名 file）。")

    new_job_id = uuid.uuid4().hex
    job_dir = DATA_DIR / new_job_id
    job_dir.mkdir(parents=True, exist_ok=False)
    input_path = job_dir / "input.zip"

    try:
        total_size, sha256_hex = await _spool_upload(file, input_path)
    except Exception as exc:  # 上传落盘失败
        shutil.rmtree(job_dir, ignore_errors=True)
        raise HTTPException(status_code=400, detail=f"原包接收失败：{exc}") from exc

    if total_size == 0:
        shutil.rmtree(job_dir, ignore_errors=True)
        raise HTTPException(status_code=400, detail="上传的原包为空（0 字节）。")

    output_zip = job_dir / "recovered.zip"
    try:
        result = recover_package(
            str(input_path), expected, str(output_zip),
            chunk_size=DEFAULT_CHUNK_SIZE,
        )
    except Exception as exc:
        # 保留现场以便排查；返回 500 并带任务 id
        (job_dir / "error.txt").write_text(
            f"{type(exc).__name__}: {exc}\n", encoding="utf-8")
        raise HTTPException(
            status_code=500,
            detail=f"恢复处理失败（job_id={new_job_id}）：{type(exc).__name__}: {exc}",
        ) from exc

    result["job_id"] = new_job_id
    result["archive"] = {
        "filename": file.filename or "upload.zip",
        "size": total_size,
        "sha256": sha256_hex,
    }
    result["download_url"] = f"/downloads/{new_job_id}/recovered.zip"
    for page in result["recovered"]:
        page["download_url"] = result["download_url"]

    (job_dir / "result.json").write_text(
        json.dumps(result, ensure_ascii=False, indent=2), encoding="utf-8")

    return RecoverResponse(**result)


@app.post(
    "/api/recover/resume",
    response_model=RecoverResponse,
    summary="断电尾段续传：旧任务号 + 起始偏移 + 新尾段",
    responses={400: {"description": "偏移与旧原包字节数不符 / 尾段为空 / 参数缺失"},
               404: {"description": "旧任务不存在"},
               409: {"description": "旧任务原包缺失"},
               500: {"description": "续传处理内部错误"}},
)
@app.post("/api/resume", response_model=RecoverResponse, include_in_schema=False)
async def resume_recover(
    job_id: str | None = Form(
        None, description="旧任务号（POST /api/recover 返回的 32 位 hex job_id）"),
    old_job_id: str | None = Form(None, description="job_id 的兼容别名"),
    offset: int | None = Form(
        None, description="尾段在完整原包中的起始字节偏移；必须等于旧原包字节数"),
    start_offset: int | None = Form(None, description="offset 的兼容别名"),
    start_byte_offset: int | None = Form(
        None, description="offset 的兼容别名（起始字节偏移）"),
    tail: UploadFile | None = File(None, description="新收到的尾段字节（从 offset 处开始）"),
    tail_file: UploadFile | None = File(None, description="tail 的兼容字段名"),
    file: UploadFile | None = File(None, description="tail 的兼容字段名 file"),
) -> RecoverResponse:
    """续传入口：旧任务的预期页名自动沿用，无需再次提交。

    偏移 ``offset`` 必须等于旧任务原包（``input.zip``）的字节数；否则
    400 拒绝。续传产生**全新任务号**与新下载地址，旧任务的
    ``result.json`` 与 ``recovered.zip`` 不受影响、仍可按原链接取回。
    """
    resolved_offset = (offset if offset is not None
                       else (start_offset if start_offset is not None
                             else start_byte_offset))
    resolved_tail = tail or tail_file or file
    return await _run_resume(job_id or old_job_id, resolved_offset,
                            resolved_tail)


@app.get("/api/jobs/{job_id}", response_model=RecoverResponse,
         summary="查询某次恢复任务的完整结果")
def get_job(job_id: str) -> RecoverResponse:
    result_path = _job_dir(job_id) / "result.json"
    if not result_path.is_file():
        raise HTTPException(status_code=404, detail="任务结果不存在或已过期清理。")
    data = json.loads(result_path.read_text(encoding="utf-8"))
    return RecoverResponse(**data)


@app.get("/downloads/{job_id}/recovered.zip",
         summary="下载恢复出的合格页新 ZIP")
def download_recovered_zip(job_id: str) -> FileResponse:
    job_dir = _job_dir(job_id)
    zip_path = job_dir / "recovered.zip"
    if not zip_path.is_file():
        raise HTTPException(status_code=404, detail="结果 ZIP 不存在。")
    return FileResponse(
        str(zip_path),
        media_type="application/zip",
        filename="recovered_pages.zip",
        headers={"X-Job-Id": job_id},
    )


@app.get("/api/jobs/{job_id}/result.json", include_in_schema=False,
         summary="下载任务结果 JSON")
def download_result_json(job_id: str) -> FileResponse:
    result_path = _job_dir(job_id) / "result.json"
    if not result_path.is_file():
        raise HTTPException(status_code=404, detail="任务结果不存在。")
    return FileResponse(
        str(result_path), media_type="application/json",
        filename=f"recovery-result-{job_id[:8]}.json")
