"""HTTP 响应模型（仅用于 /docs 的 OpenAPI 展示与响应校验）。"""

from __future__ import annotations

from typing import Optional

from pydantic import BaseModel, Field


class ArchiveInfo(BaseModel):
    filename: str = Field(description="上传时的原包文件名")
    size: int = Field(description="原包字节数")
    sha256: str = Field(description="原包 SHA-256（边收边算）")


class ScanStop(BaseModel):
    status: str = Field(description="completed=本地条目扫描走完；stopped=中途停止")
    reason: Optional[str] = Field(
        default=None,
        description="停止原因代码：truncated_signature/truncated_header/"
                    "truncated_data/bad_signature/unsupported_zip64/"
                    "unsupported_data_descriptor/eof_after_local_entries/"
                    "central_directory_reached 等")
    stop_offset: int = Field(
        description="停止逻辑边界偏移：出问题条目的本地头起始偏移"
                    "（= 最后一个完整定界条目之后的第一个位置）")
    error_offset: int = Field(description="实际检测到异常时的读取位置（截断时≈文件长度）")
    eof_offset: int = Field(description="归档文件总长度（EOF 偏移）")
    last_complete_offset: int = Field(description="最后一个完整定界条目的结束偏移")
    message: str = Field(description="中文诊断说明，含具体字节偏移")


class EntryInfo(BaseModel):
    index: int
    name: str
    header_offset: int
    data_offset: int
    compression: str
    method: int
    flags: int
    encrypted: bool
    utf8_name: bool
    zip64: bool
    crc_expected: int
    compressed_size: int
    uncompressed_size: int
    verification: str = Field(
        description="ok / crc_mismatch / size_mismatch / inflate_error / "
                    "truncated_* / unsupported_* 等")
    detail: str = ""
    crc_actual: Optional[int] = None
    uncompressed_size_actual: Optional[int] = None
    crc_expected_hex: str = ""
    crc_actual_hex: Optional[str] = None


class RecoveredPage(BaseModel):
    name: str = Field(description="请求中的预期页名")
    zip_entry: str = Field(description="新 ZIP 内使用的条目名（已做路径净化）")
    size: int = Field(description="校验通过的未压缩页字节数")
    crc32: str = Field(description="页数据 CRC32（十六进制）")
    source_name: str
    source_header_offset: int
    source_data_offset: int
    compression: str
    download_url: str = Field(description="结果 ZIP 下载地址")


class RescanOccurrence(BaseModel):
    index: int
    name: str
    header_offset: int
    data_offset: int
    compression: str
    verification: str
    detail: str = ""
    crc_expected: int
    crc_actual: Optional[int] = None
    crc_expected_hex: str = ""
    crc_actual_hex: Optional[str] = None
    compressed_size: int
    uncompressed_size: int


class RescanItem(BaseModel):
    name: str = Field(description="需要补扫的预期页名")
    reason: str = Field(description="duplicate_name/missing/crc_mismatch/"
                                    "truncated_data/inflate_error/unsupported_* 等")
    reason_zh: Optional[str] = None
    message: str = Field(description="面向值班员的中文说明")
    occurrences: list[RescanOccurrence] = Field(
        default_factory=list,
        description="包内所有同名条目及其核验情况（重名时用于人工核对偏移）")


class Summary(BaseModel):
    expected: int
    recovered: int
    rescan: int
    entries_scanned: int
    scan_status: str
    stop_reason: Optional[str] = None


class ResumeInfo(BaseModel):
    """``POST /api/recover/resume`` 续传血缘信息（普通首次恢复时为 null）。"""

    source_job_id: str = Field(description="被续传的旧任务号")
    offset: int = Field(description="提交的尾段起始字节偏移（必须等于旧原包字节数）")
    tail_size: int = Field(description="本次新收到尾段的字节数")
    old_archive_size: int = Field(description="旧原包字节数（校验偏移的依据）")
    concatenated_size: int = Field(description="旧原包 + 尾段拼接后的整包字节数")
    scan_resume_offset: int = Field(
        description="旧报告 scan.stop_offset，即续扫在拼接流中的逻辑起点")
    concat_sha256: str = Field(description="拼接后整包的 SHA-256")
    prefix_entries_reused: int = Field(
        default=0, description="沿用旧核验结论、未重读正文的前缀条目数")
    pages_reused_from_old_zip: int = Field(
        default=0, description="直接复用旧恢复包已校验内容的页数")
    pages_extracted_from_concat: int = Field(
        default=0, description="从拼接流重新抽取/核验的页数（边界条目+尾段条目）")


class RecoverResponse(BaseModel):
    job_id: str
    archive: ArchiveInfo
    expected_pages: list[str]
    scan: ScanStop
    entries: list[EntryInfo]
    recovered: list[RecoveredPage]
    rescan_list: list[RescanItem]
    download_url: str = Field(description="完整结果新 ZIP 的下载地址")
    summary: Summary
    resume: Optional[ResumeInfo] = Field(
        default=None, description="续传任务的血缘与效率信息；首次恢复为 null")
