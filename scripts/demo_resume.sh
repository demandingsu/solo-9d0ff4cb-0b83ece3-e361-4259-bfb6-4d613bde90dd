#!/usr/bin/env bash
# 断电尾段续传端到端演示（curl 版）。
#
# 构造与 samples/truncated_scan.zip 同构的断电前缀 + 新尾段，依次调用：
#   POST /api/recover          提交旧前缀 -> 旧任务（只恢复 page_001..004）
#   POST /api/recover/resume   旧任务号 + offset=旧包字节数 + tail 尾段
# 然后下载续传新结果包并用 Python zipfile 校验，再按旧链接取回旧恢复包。
#
# 用法：
#   BASE_URL=http://127.0.0.1:8000 bash scripts/demo_resume.sh
# （需要 curl 与 python3；无 curl 时用纯标准库的 python3 scripts/demo_resume.py）
set -euo pipefail

BASE_URL="${BASE_URL:-http://127.0.0.1:8000}"
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
OUT="$ROOT/demo-output-resume-sh"
mkdir -p "$OUT/fixture"

if ! command -v curl >/dev/null 2>&1; then
  echo "未找到 curl；请改用：python3 scripts/demo_resume.py" >&2
  exit 2
fi

curl -fsS "$BASE_URL/healthz" >/dev/null || {
  echo "服务不可用：$BASE_URL/healthz" >&2
  echo "请先启动：docker compose up --build  或  uvicorn app.main:app" >&2
  exit 2
}

# ---- 构造确定性夹具：6 页完好包在 page_005 正文 1/3 处切断 ----------------
python3 - "$ROOT" "$OUT/fixture" <<'PY'
import json, sys
from pathlib import Path
root = Path(sys.argv[1]); out = Path(sys.argv[2])
sys.path.insert(0, str(root))
from app.sample_factory import PAGE_NAMES, build_zip_bytes, demo_pages
from app.zip_recovery import METHOD_STORED, METHOD_DEFLATE

pages = demo_pages()
entries = [(PAGE_NAMES[i], pages[PAGE_NAMES[i]],
            METHOD_STORED if i % 2 == 0 else METHOD_DEFLATE)
           for i in range(6)]
full, manifest = build_zip_bytes(entries)
cut = manifest[4]["data_offset"] + max(1, manifest[4]["compressed_size"] // 3)
(out / "old.zip").write_bytes(full[:cut])
(out / "tail.bin").write_bytes(full[cut:])
(out / "names.json").write_text(json.dumps(PAGE_NAMES, ensure_ascii=False),
                                encoding="utf-8")
print(f"fixture: old={cut}B tail={len(full)-cut}B stop_offset={manifest[4]['header_offset']}")
PY

OLD="$OUT/fixture/old.zip"
TAIL="$OUT/fixture/tail.bin"
NAMES="$(cat "$OUT/fixture/names.json")"
OFFSET="$(stat -c%s "$OLD")"

echo "=============================================================================="
echo "[1] POST /api/recover 旧截断前缀（offset 基线大小=$OFFSET）"
curl -sS -X POST "$BASE_URL/api/recover" \
  -F "file=@$OLD;type=application/zip" \
  -F "expected_pages=$NAMES" -o "$OUT/old.response.json"
python3 - "$OUT/old.response.json" <<'PY'
import json, sys
r = json.load(open(sys.argv[1], encoding="utf-8"))
s, sm = r["scan"], r["summary"]
print(f"  old job_id={r['job_id']}  scan={s['status']}/{s['reason']} "
      f"stop_offset={s['stop_offset']}")
print(f"  旧恢复 {sm['recovered']} 页: {[p['name'] for p in r['recovered']]}")
print(f"  旧补扫 {sm['rescan']} 页: {[i['name'] + ':' + i['reason'] for i in r['rescan_list']]}")
PY
OLD_ID="$(python3 -c "import json;print(json.load(open('$OUT/old.response.json',encoding='utf-8'))['job_id'])")"
OLD_URL="$(python3 -c "import json;print(json.load(open('$OUT/old.response.json',encoding='utf-8'))['download_url'])")"

echo "=============================================================================="
echo "[2] POST /api/recover/resume job_id=$OLD_ID offset=$OFFSET tail"
curl -sS -X POST "$BASE_URL/api/recover/resume" \
  -F "job_id=$OLD_ID" \
  -F "offset=$OFFSET" \
  -F "tail=@$TAIL;type=application/octet-stream" \
  -o "$OUT/resume.response.json"
python3 - "$OUT/resume.response.json" <<'PY'
import json, sys
r = json.load(open(sys.argv[1], encoding="utf-8"))
if "job_id" not in r:
    print("  续传失败:", json.dumps(r, ensure_ascii=False)[:800]); sys.exit(1)
s, sm, rs = r["scan"], r["summary"], r.get("resume") or {}
print(f"  new job_id={r['job_id']}")
print(f"  resume={json.dumps(rs, ensure_ascii=False)}")
print(f"  scan={s['status']}/{s['reason']} stop_offset={s['stop_offset']} eof={s['eof_offset']}")
print(f"  新恢复 {sm['recovered']} 页: {[p['name'] for p in r['recovered']]}")
print(f"  新补扫 {sm['rescan']} 页: {[i['name'] + ':' + i['reason'] for i in r['rescan_list']]}")
print(f"  download: {r['download_url']}")
PY
NEW_URL="$(python3 -c "import json;print(json.load(open('$OUT/resume.response.json',encoding='utf-8'))['download_url'])")"

echo "=============================================================================="
echo "[3] 下载续传新结果包并校验"
curl -fsS -o "$OUT/resumed.recovered.zip" "$BASE_URL$NEW_URL"
python3 - "$OUT/resumed.recovered.zip" <<'PY'
import sys, zipfile
p = sys.argv[1]
with zipfile.ZipFile(p) as zf:
    bad = zf.testzip()
    names = zf.namelist()
print(f"  新结果 ZIP 条目={names} CRC={'通过' if bad is None else '损坏:' + bad}")
if bad is not None or len(names) != 6:
    sys.exit(1)
PY

echo "=============================================================================="
echo "[4] 旧链接原样取回：旧恢复包仍为 page_001..004"
curl -fsS -o "$OUT/old.recovered.zip" "$BASE_URL$OLD_URL"
python3 - "$OUT/old.recovered.zip" <<'PY'
import sys, zipfile
p = sys.argv[1]
with zipfile.ZipFile(p) as zf:
    names = zf.namelist()
    bad = zf.testzip()
print(f"  旧恢复包条目={names} CRC={'通过' if bad is None else '损坏:' + bad}")
assert names == ["page_001.png", "page_002.png", "page_003.png", "page_004.png"]
assert bad is None
PY

echo "=============================================================================="
echo "[5] 错误偏移必须 400"
code="$(curl -sS -o "$OUT/bad-offset.json" -w '%{http_code}' -X POST "$BASE_URL/api/recover/resume" \
  -F "job_id=$OLD_ID" -F "offset=$((OFFSET - 1))" -F "tail=@$TAIL")"
echo "  offset=$((OFFSET - 1)) -> HTTP $code（期望 400）"
test "$code" = "400"

echo "=============================================================================="
echo "续传 curl 演示全部通过 ✅ 产物在 $OUT"
