# 扫描页断电恢复服务（Scan ZIP Recovery）

扫描机断电后，值班员需要从没写完的 ZIP 里找回扫描页。本项目提供一个
FastAPI 服务：接收**原包 ZIP** 与**预期页名**，在**没有中央目录**的情况下
顺序扫描本地文件头、逐条做 CRC32/尺寸核验；遇到截断或无法定界立即停止并
报告字节偏移；把「唯一匹配、校验通过、未重名」的预期页流式打包成新 ZIP，
返回下载地址与**补扫清单**。

- 交互文档：服务启动后访问 <http://localhost:8000/docs>（Swagger UI；
  Swagger UI 5.36.0 资源已 vendored 到 `app/static/swagger/` 并由本服务
  本地托管，无外网/CDN 受限也能完整打开）
- 中文演示首页：<http://localhost:8000/>
- 随附完好包与 4 类损坏/边界样例：`samples/`，并通过 `/samples/` 静态提供下载

---

## 1. 需求与实现对照

| 需求 | 实现 |
| --- | --- |
| FastAPI 接收原包和预期页名 | `POST /api/recover`，`multipart/form-data`：`file` + `expected_pages`（JSON 数组字符串 / 重复表单字段 / 换行逗号分隔均可） |
| 中央目录缺失也要核验已写入条目 | 核心扫描器 `app/zip_recovery.py` 从字节 0 顺序解析 `PK\x03\x04` 本地头，完全不读中央目录；`no_central_dir.zip` 样例验证 |
| 截断 / 无法定界即停止并报告字节偏移 | `ScanStop` 返回 `status/reason/stop_offset/error_offset/eof_offset/last_complete_offset/message`；覆盖签名截断、头截断、数据截断、坏签名 |
| 仅支持头带大小和 CRC32 的未加密 Stored/Deflate、非 ZIP64 | 严格判定 flag bit0（加密）、bit3（数据描述符）、方法 0/8、`0xFFFFFFFF` ZIP64 哨兵；越界类型明确记录/停止，不静默猜测 |
| 预期页重名即使一份完好也补扫 | 同名匹配条目 ≥2 即判 `duplicate_name` 进补扫清单，不进结果 ZIP（两份都完好、或一好一坏均有测试） |
| 完整、校验通过且未重名的预期页装进新 ZIP，返回下载地址和补扫清单 | 第二遍分块抽取并由 `StreamingZipWriter` 写成标准 Stored ZIP（带头内 CRC/尺寸 + 中央目录）；响应含 `download_url` 与 `rescan_list` |
| 内存不随单页大小增长 | 接收落盘、扫描核验、抽取打包全部 1 MiB 分块流式；96 MiB 单页探针实测进程 RSS 高水位 ≈ 18 MiB，与 16 MiB 页持平 |
| **断电尾段续传**：旧任务号 + 起始偏移 + 新尾段，沿用旧预期页 | `POST /api/recover/resume`（另有 `/api/resume` 别名；`POST /api/recover` 携带 `job_id` 同样分流）；偏移必须等于旧原包字节数否则 400；核心 `resume_package()` 用 `ConcatReader` 逻辑拼接旧包+尾段，复用旧报告前缀条目核验结论，只从旧 `stop_offset` 续扫；结果与拼接整包恢复在 `scan/entries/rescan_list/摘要/页内容` 上逐字段一致 |
| **续传识别尾段另一条同名记录 → 原找回页改补扫**（后一条正文仍截断也生效） | 合并后完整条目集统一走 `decide_expected`：同名 ≥2 即 `duplicate_name`；自测 R4 与 HTTP 4b 均覆盖 `[ok, truncated_data]` 两份记录 |
| **续传扫描读取量不随旧已验完条目体积增长** | 前缀条目零正文重读（种子记录复用）；未变的前缀恢复页直接流式复用旧 `recovered.zip` 已校验内容；8 MiB 前缀夹具实测续扫从旧包仅读 **142 字节**（边界头 + 残体） |
| **续传返回新任务与下载地址；旧报告/旧恢复包原链接原样保留** | 续传一律创建**新 job 目录**（`tail.bin` + `recovered.zip` + `result.json`，含 `resume` 血缘块）；旧任务目录只读，自测逐字节比对旧 `result.json`/`recovered.zip` 与旧下载响应在续传前后不变 |
| Docker Compose 启动，附完好包和损坏样例，在 /docs 演示 | `Dockerfile`（含 `test` 自测目标）+ `docker-compose.yml`（`api` 服务与 `test` profile 的 `selftest`）；`samples/` 5 个样例 + `expected_pages.json`；首页与 `scripts/demo_api.py`、`scripts/demo_api.sh`、`scripts/demo_resume.py`、`scripts/demo_resume.sh` |

## 2. 目录结构

```
.
├── app/
│   ├── main.py             # FastAPI 路由、任务目录、静态样例、中文首页
│   ├── schemas.py          # 响应 Pydantic 模型（/docs schema）
│   ├── zip_recovery.py     # 核心：顺序扫描、流式 CRC/解压核验、决策、流式 ZIP 写出
│   └── sample_factory.py   # 纯标准库生成演示样例（合法 PNG 扫描页 + 各类损坏包）
├── scripts/
│   ├── make_samples.py     # 重新生成 samples/
│   ├── selftest.py         # 182 项自测：核心场景/边界/续传等价/HTTP/内存缩放
│   ├── demo_api.py         # 纯标准库端到端演示客户端（无 curl 依赖）
│   ├── demo_api.sh         # curl 版端到端演示脚本（5 个样例）
│   ├── demo_resume.py      # 纯标准库续传端到端演示（旧前缀→尾段→等价核对）
│   └── demo_resume.sh      # curl 版续传端到端演示脚本
├── samples/                # 随附样例（已生成，可直接用于 /docs Try it out）
│   ├── good_scan.zip           # 完好包：6 页，Stored/Deflate 混合，含中央目录
│   ├── truncated_scan.zip      # 断电截断：page_005 数据写 1/3 时切断，page_006 未写入
│   ├── duplicate_names.zip     # page_002.png 重名两份且均 CRC 完好
│   ├── bad_crc.zip             # page_003 数据区 1 字节翻转（CRC 失败，边界完整）
│   ├── no_central_dir.zip      # 4 个本地条目完整，中央目录/EOCD 被截掉
│   └── expected_pages.json    # 每个样例对应的预期页名
├── data/                   # 运行时任务目录（<job_id>/input.zip、recovered.zip、result.json；
│                           #   续传新任务另含 tail.bin 与 resume 血缘块）
├── Dockerfile
├── docker-compose.yml
├── requirements.txt        # 运行依赖（版本即本地实测版本）
└── requirements-dev.txt     # 自测额外依赖（httpx）
```

## 3. 扫描与判定语义

### 3.1 支持的条目画像

本地文件头（30 字节固定部分 + 文件名 + 额外字段）按小端解析：

- 签名必须是 `PK\x03\x04`；
- general purpose flag **bit 0 = 0**（未加密）；
- flag **bit 3 = 0**：CRC32、压缩尺寸、未压缩尺寸以本地头字段为准（不使用数据描述符）；
- 压缩方法 ∈ {0 Stored, 8 Deflate}；
- 尺寸字段不得为 `0xFFFFFFFF`（非 ZIP64）。

核验方式（全部增量、分块）：

- Stored：直接对数据块做 `zlib.crc32` 并累计长度；
- Deflate：`zlib.decompressobj(-15)` 增量 raw-inflate，对解压输出做 CRC32、累计尺寸，
  并检查流正常结束（`eof`）、无多余数据；
- 每条记录输出 `verification`：`ok` / `crc_mismatch` / `size_mismatch` /
  `inflate_error` / `truncated_data` / `truncated_header` /
  `unsupported_encrypted` / `unsupported_method` 等。

### 3.2 停止与偏移

扫描严格按「上一条目 `data_offset + compressed_size`」定界到下一条目：

- 文件正常到 EOF（所有本地条目完整）→ `completed / eof_after_local_entries`
  （中央目录缺失的典型断电形态）；
- 遇到中央目录签名 `PK\x01\x02` → `completed / central_directory_reached`；
- 签名不足 4 字节、固定头/文件名不足、条目数据不足声明尺寸 → `stopped`，
  原因分别为 `truncated_signature / truncated_header / truncated_data`；
- 期望位置出现其他字节 → `stopped / bad_signature`；
- 遇到 ZIP64 哨兵或 bit3 数据描述符 → 在该条目偏移停止
  （`unsupported_zip64 / unsupported_data_descriptor`）；
- 加密或其他压缩法但头内尺寸权威、边界可定界 → 记录 `unsupported_*` 后
  **按声明尺寸跳过并继续**扫描，尽量恢复后续页。

偏移字段含义（响应 `scan` 对象）：

| 字段 | 含义 |
| --- | --- |
| `stop_offset` | 停止逻辑边界：出问题条目的**本地头起始偏移**（= 最后一个完整定界条目之后的第一个位置） |
| `error_offset` | 实际检测到异常时的读取位置（数据截断时通常等于文件长度 EOF） |
| `eof_offset` | 归档文件总字节数 |
| `last_complete_offset` | 最后一个完整定界条目的结束偏移 |
| `message` | 中文诊断，含具体偏移与缺失字节数 |

每条 `entries[]` 还带 `header_offset / data_offset / compressed_size`，可据此
精确定位断电写入点。

### 3.3 预期页决策

预期页名先规范化（JSON 数组 / 重复字段 / 换行逗号分隔、去重保序），匹配规则：
精确匹配条目名；若预期名是纯文件名，也允许匹配 `目录/预期名` 形式。

对每个预期页：

1. 包内同名条目 **≥ 2** → `rescan / duplicate_name`（即使其中一份 `ok`），
   `occurrences` 列出全部同名条目的偏移与核验状态；
2. 恰好 1 条且 `verification=ok` → `recover`，进入结果 ZIP；
3. 恰好 1 条但核验失败 → `rescan`，原因透传（`crc_mismatch` 等）；
4. 0 条 → `rescan / missing`；若扫描中途停止，message 会注明停止偏移，
   提示该页可能位于未扫描区域。

结果 ZIP 为标准 Stored ZIP（UTF-8 文件名标志、头内 CRC/尺寸、中央目录、EOCD），
条目名经路径净化（去除绝对路径与 `..` 穿越段）；打包后还会把输出流增量 CRC/尺寸
与首遍核验值交叉比对。

## 4. API

### `POST /api/recover`

`multipart/form-data`：

- `file`（必填）：断电遗留的 ZIP 原包；
- `expected_pages`（必填，至少一个页名）：字符串数组（Swagger 可逐项添加）、
  或 JSON 数组字符串、或换行/逗号分隔文本。

响应 `200 RecoverResponse`（结构见 `/docs` schema），关键字段：

```json
{
  "job_id": "32 位 hex",
  "archive": {"filename": "truncated_scan.zip", "size": 169618, "sha256": "..."},
  "expected_pages": ["page_001.png", "..."],
  "scan": {"status": "stopped", "reason": "truncated_data",
           "stop_offset": 156500, "error_offset": 169618,
           "eof_offset": 169618, "last_complete_offset": 156500, "message": "..."},
  "entries": ["...每条本地条目的完整记录..."],
  "recovered": [{"name": "page_001.png", "zip_entry": "page_001.png",
                 "size": 39042, "crc32": "2a6ada7d",
                 "source_header_offset": 0, "download_url": "/downloads/.../recovered.zip"}],
  "rescan_list": [{"name": "page_005.png", "reason": "truncated_data",
                   "reason_zh": "...", "message": "...", "occurrences": []}],
  "download_url": "/downloads/{job_id}/recovered.zip",
  "summary": {"expected": 6, "recovered": 4, "rescan": 2,
             "entries_scanned": 5, "scan_status": "stopped",
             "stop_reason": "truncated_data"}
}
```

其他端点：

- `POST /api/recover/resume`：**断电尾段续传**（旧任务号 + `offset` + `tail`，详见下文专节）；另有 `POST /api/resume` 别名，`POST /api/recover` 携带 `job_id` 也会分流到续传；
- `GET /api/jobs/{job_id}`：复查任务完整结果（续传新任务的结果含 `resume` 血缘块）；
- `GET /downloads/{job_id}/recovered.zip`：下载结果新 ZIP
  （`Content-Disposition: attachment; filename="recovered_pages.zip"`）；
- `GET /api/jobs/{job_id}/result.json`：下载结果 JSON；
- `GET /samples/`：样例目录浏览与下载；
- `GET /healthz`：健康检查。

curl 示例：

```bash
curl -sS -X POST http://localhost:8000/api/recover \
  -F "file=@samples/truncated_scan.zip" \
  -F 'expected_pages=["page_001.png","page_002.png","page_003.png","page_004.png","page_005.png","page_006.png"]' \
  | python3 -m json.tool

curl -sS -OJ http://localhost:8000/downloads/<job_id>/recovered.zip
```

### `POST /api/recover/resume`（断电尾段续传）

断电扫描包的尾段补传到机房后，值班员**不必重传整包、也不必让前面的完整页
重新核验**：把旧任务号、尾段起始字节偏移和新收到的尾段提交到本入口，服务
沿用旧任务的预期页名，在「旧原包 + 尾段」的逻辑拼接流上续扫，产出一个
**全新任务**及其下载地址。

`multipart/form-data` 字段（括号内为兼容别名）：

| 字段 | 必填 | 说明 |
| --- | --- | --- |
| `job_id`（`old_job_id`） | 是 | 旧任务号，即首次 `POST /api/recover` 返回的 32 位 hex `job_id`；旧任务目录须含 `result.json` 与 `input.zip` |
| `offset`（`start_offset`） | 是 | 尾段在**完整原包**中的起始字节偏移，**必须恰好等于旧原包字节数**（旧任务 `archive.size` / 落盘 `input.zip` 大小 / 旧 `scan.eof_offset`）。注意它不是旧 `scan.stop_offset`（后者是截断条目头偏移，通常更小）；不符一律 `400` 拒绝 |
| `tail`（`tail_file`、`file`） | 是 | 新收到的尾段原始字节，即完整包 `[offset, EOF)` 段；空尾段 `400` |

- 预期页名**不需要也不会**被重新提交：服务读取旧任务 `result.json` 的
  `expected_pages` 沿用（去重保序后的同一名单）。
- 输入画像与首次恢复完全相同：仅未加密、本地头带权威 CRC32 与尺寸
  （bit3=0）、非 ZIP64、Stored(0)/Deflate(8)；截在**条目头**（签名/固定
  字段/文件名）或**条目正文**的旧包都支持——边界处未完成的条目会在拼接流
  上重新解析并核验。
- 响应仍是 `RecoverResponse` 结构（新 `job_id`、新 `download_url`），并多出
  `resume` 血缘块：

```json
"resume": {
  "source_job_id": "a4ae78ec…",
  "offset": 169618, "tail_size": 65584,
  "old_archive_size": 169618, "concatenated_size": 235202,
  "scan_resume_offset": 156500,
  "concat_sha256": "a984d21c…",
  "prefix_entries_reused": 4,
  "pages_reused_from_old_zip": 4,
  "pages_extracted_from_concat": 2
}
```

**等价性保证**：续传后的 `scan`（含 `stop_offset`/`reason`/中文 message/
各偏移）、`entries`、`rescan_list`、`summary` 与把 `旧原包+尾段` 物理拼接
后直接 `POST /api/recover`（或 `recover_package`）的结果**逐字段一致**，
恢复页内容逐字节一致（自测 R1/R3/R5 与 HTTP 4b 做了深比较）。

**重名跨段规则**：续扫在尾段（或边界重验）中识别出与旧前缀同名的另一条
记录时，合并后的条目集统一按重名规则决策——原先已找回的页立即改为
`duplicate_name` 补扫、不进入新结果 ZIP；**即使后一条正文仍截断**
（`truncated_data`），只要同名记录 ≥2 即生效（自测 R4）。

**读取量边界**：续传扫描以旧报告 `stop_offset` 为起点、旧前缀条目记录作为
种子直接复用核验结论，不读取旧包中已验完条目的正文；打包时未变的前缀
恢复页直接从旧任务 `recovered.zip` 流式拷贝已校验内容。8 MiB 已验完前缀
+ 小边界页的夹具中，续扫从旧 `input.zip` 仅读取 **142 字节**（边界条目
头 + 100 字节残体）。

**旧产物不可变**：续传只在 `data/<新job_id>/` 写 `tail.bin`、
`recovered.zip`、`result.json`；旧任务目录只读。无论续传成功还是被拒绝
（偏移不符/旧任务不存在/处理错误），旧报告
`GET /api/jobs/<old_job_id>` 与旧恢复包
`GET /downloads/<old_job_id>/recovered.zip` 都按原链接原样取回
（自测逐字节比对续传前后的响应与磁盘文件）。

同一续传能力还有两个等价入口：`POST /api/resume`（隐藏别名，字段兼容），
以及在 `POST /api/recover` 表单中携带 `job_id`（+ `offset` + `tail`/`file`）
时自动分流到续传流程。

curl 示例（`scripts/demo_resume.sh` / `scripts/demo_resume.py` 会自动构造
与 `samples/truncated_scan.zip` 同构的旧前缀与尾段并完成全程核对）：

```bash
# 1) 旧任务：随附 truncated_scan.zip 是 169618 字节的断电前缀
curl -sS -X POST http://localhost:8000/api/recover \
  -F "file=@samples/truncated_scan.zip" \
  -F 'expected_pages=["page_001.png","page_002.png","page_003.png","page_004.png","page_005.png","page_006.png"]'
# -> 记下 job_id；尾段是完整包从偏移 169618 开始的字节

# 2) 续传：offset 必须等于旧包字节数 169618（不是 stop_offset 156500）
curl -sS -X POST http://localhost:8000/api/recover/resume \
  -F "job_id=<old_job_id>" \
  -F "offset=169618" \
  -F "tail=@tail-segment.bin;type=application/octet-stream"
# -> 新 job_id 与 /downloads/<new_job_id>/recovered.zip；page_001..006 全恢复
```

## 5. 启动方式

### 5.1 Docker Compose（推荐，任务指定方式）

```bash
docker compose up --build        # 启动 api：http://localhost:8000
# 浏览器打开 http://localhost:8000/docs ，下载 samples/ 里的样例后 Try it out
```

- 端口 `8000`；任务产物持久化到宿主机 `./data/<job_id>/`
  （首次任务：`input.zip`、`recovered.zip`、`result.json`；续传新任务：
  `tail.bin`、`recovered.zip`、`result.json`，结果内含 `resume` 血缘块）；
- 镜像内已含 `samples/`，也可直接访问 <http://localhost:8000/samples/> 下载；
- 容器内跑端到端演示：

  ```bash
  docker compose exec api python scripts/demo_api.py        # 5 个样例全流程
  docker compose exec api python scripts/demo_resume.py     # 尾段续传等价核对
  # 或（镜像含 curl 时）宿主机执行：
  BASE_URL=http://localhost:8000 bash scripts/demo_api.sh
  BASE_URL=http://localhost:8000 bash scripts/demo_resume.sh
  ```

- 在容器里跑完整自测（含 HTTP TestClient 与内存探针）：

  ```bash
  docker compose --profile test run --rm selftest
  ```

### 5.2 本地直接运行（Python 3.11+）

```bash
python3 -m pip install -r requirements.txt
python3 scripts/make_samples.py          # 可选：重新生成 samples/
uvicorn app.main:app --host 0.0.0.0 --port 8000
# 自测（HTTP 段需要 httpx：pip install -r requirements-dev.txt）
python3 scripts/selftest.py
# 端到端演示（服务启动后）
python3 scripts/demo_api.py          # 5 个样例首次恢复
python3 scripts/demo_resume.py      # 尾段续传 + 与拼接整包等价核对
```

数据目录可用环境变量覆盖：`RECOVERY_DATA_DIR`（默认 `./data`）、
`SAMPLES_DIR`（默认 `./samples`）。

## 6. 实测结果（本仓库交付前已执行）

自测脚本 `scripts/selftest.py` 共 **182 项断言全部通过（exit 0）**，覆盖：

- 5 个交付样例的全部预期行为（恢复页数、补扫原因、偏移等值、输出 ZIP 字节级一致）；
- 边界：重名且一份 CRC 坏、加密标志跳过续扫、bit3 描述符停止、ZIP64 哨兵停止、
  坏签名 `bad_signature`、签名截断 `truncated_signature`、UTF-8 中文条目名、
  极小分块下 Deflate 中途解压报错时按声明尺寸对齐边界继续扫描；
- 名称规范化（JSON/重复字段/换行逗号/去重）；
- **续传核心（第 7 节 R1–R5，84 项新增断言）**：
  - R1 与交付 `truncated_scan.zip` 同构的正文截断续传：`scan/entries/rescan_list/
    summary` 与拼接整包恢复**深比较完全一致**，6 页内容逐字节相同；错误偏移
    （`±1`、`stop_offset`、`0`、负数）全部 `ResumeOffsetMismatch`；旧
    `result.json`/`recovered.zip` 字节不变；血缘块尺寸/复用计数/SHA-256 正确；
  - R2 4 MiB+ 已验完前缀 + 小边界页：计数流实测续扫从旧包只读 **142 字节**，
    远小于前缀体积；两个旧大页经旧恢复包复用、边界页从拼接流抽取；
  - R3 旧包截在签名仅 4 字节 / 固定字段中途 / 文件名中途三种条目头截断，
    续传均与整包恢复一致且三页字节正确；
  - R4 尾段出现第二条同名 `page_002`（后一条正文仍 `truncated_data`）：
    原找回页改判 `duplicate_name` 补扫，新 ZIP 不含该页，停止偏移落在后一条
    头；与直接恢复拼接包深比较一致；旧恢复包仍保留第一份 page_002；
  - R5 旧扫描已 `completed/eof_after_local_entries` 的干净边界续传同样等价；
- FastAPI TestClient 端到端：`/healthz`、`/docs`、首页、`/samples` 下载、
  POST 200、结果 ZIP 下载并 `zipfile.testzip()` 通过、任务查询/404、
  重复表单字段、缺页名 400、空包 400；
- **续传 HTTP（4b）**：`/api/recover/resume` 与 `/api/resume` 别名、
  `/api/recover` 携带 `job_id` 分流、`job_id/old_job_id`、`offset/start_offset`、
  `tail/tail_file/file` 兼容字段；新任务号/下载地址/`resume` 血缘、新 ZIP 6 页、
  旧 JSON/旧 ZIP 响应与磁盘字节续传前后不变、偏移不符 400 且不建目录、
  未知/非法旧任务 404、缺尾段/缺偏移 400、HTTP 重名跨段转补扫与旧包保留；
- 仓库 `samples/` 交付文件逐项复核；
- 内存缩放：独立子进程分别构造 **16 MiB 与 96 MiB 单页** 包并走完整
  扫描+打包，`/proc/self/status` VmHWM 分别约 **23.6 / 23.8 MiB**（本沙箱
  当前依赖环境；基线交付环境曾测得 18.5 MiB；页大小放大 6 倍 RSS 高水位
  增量 ≈ 0.1 MiB，无整页驻留；探针内 `getrusage` 因 fork 继承父进程峰值会
  显示约 52–56 MiB，故以 exec 后自身 VmHWM 为准）。

另对真实 uvicorn 进程（`fastapi==0.165.2` 等 `requirements.txt` 锁定版本）
跑了 `scripts/demo_api.py`、`scripts/demo_api.sh`、`scripts/demo_resume.py`、
`scripts/demo_resume.sh`：5 个首次恢复场景与续传场景全部符合预期，下载的结果
ZIP 经 Python `zipfile` 校验均通过。续传关键实测（交付截断样例同构夹具）：

```
旧任务: scan=stopped/truncated_data stop_offset=156500 eof=169618
        recovered=page_001..004 ; rescan=page_005(truncated_data), page_006(missing)
续传:   POST /api/recover/resume job_id=<old> offset=169618 tail=65584B
新任务: scan=completed/central_directory_reached stop_offset=234832 eof=235202
        recovered=page_001..006 ; rescan=空
        prefix_entries_reused=4 ; pages_reused_from_old_zip=4 ; extracted=2
        旧 /api/jobs/<old> 与 /downloads/<old>/recovered.zip 字节不变
```

## 7. 限制与未完成项（如实说明）

1. **本交付沙箱没有 Docker / Docker Compose 守护进程**（`docker`、`podman`
   均不存在，也无 `/var/run/docker.sock`），因此 `docker compose up --build`
   未在本环境实际构建运行；已用与 `requirements.txt` 完全相同的依赖版本在
   本机 Python 3.11 真实启动 uvicorn 并完成全部端到端验证，`docker-compose.yml`
   已通过 YAML 解析校验，Dockerfile 按标准 python:3.11-slim 多阶段编写。
   在装有 Docker 的目标机器上执行第 5.1 节命令即可。
2. 按任务约定**不支持**加密包、ZIP64、数据描述符（bit3）、Stored/Deflate
   以外的压缩法；遇到时会给出明确原因与偏移（加密/其他压缩且边界可定时会
   跳过续扫），不会尝试解密或解压。
3. 任务产物保存在 `data/<job_id>/`，目前**没有自动过期清理**与鉴权/多用户
   隔离；演示与值班内网使用足够，若长期部署建议加定期清理与访问控制。
4. 扫描以本地头顺序为准，未做中央目录与本地头的交叉比对（任务核心场景是
   中央目录缺失）；对带中央目录的完好包同样正常工作（会在扫到中央目录签名时
   收尾）。
5. 样例中的扫描页是脚本生成的合法 PNG 图案（非真实扫描影像），用于确定性
   验证；接入真实扫描件时直接用 `POST /api/recover` 上传即可，解析器对
   任意 Stored/Deflate 页内容透明。
