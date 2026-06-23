from __future__ import annotations

import email
import imaplib
import re
from dataclasses import dataclass
from email.header import decode_header
from email.message import Message
from typing import Iterable

from opencmail.config import EmailConfig, JUNK_FOLDER_CANDIDATES
from opencmail.logger import get_logger

log = get_logger("imap")

# 网易邮箱要求客户端在 SELECT 前发送 ID 命令，否则会返回 Unsafe Login
imaplib.Commands["ID"] = ("AUTH",)

_CHARSET_ALIASES = {
    "gb": "gbk",
    "gb2312-80": "gb2312",
    "x-gb2312": "gb2312",
    "cp936": "gbk",
    "ms936": "gbk",
}


def _normalize_charset(charset: str | None) -> str:
    if not charset:
        return "utf-8"
    name = charset.strip().lower().replace("_", "-")
    return _CHARSET_ALIASES.get(name, name)


def _decode_bytes(payload: bytes, charset: str | None) -> str:
    encodings: list[str] = []
    normalized = _normalize_charset(charset)
    encodings.append(normalized)
    for fallback in ("gb18030", "gbk", "gb2312", "utf-8", "latin-1"):
        if fallback not in encodings:
            encodings.append(fallback)
    for enc in encodings:
        try:
            return payload.decode(enc)
        except (LookupError, UnicodeDecodeError):
            continue
    return payload.decode("utf-8", errors="replace")


@dataclass
class MailItem:
    uid: str
    subject: str
    sender: str
    date: str
    body: str


def _decode_mime_header(value: str | None) -> str:
    if not value:
        return ""
    parts: list[str] = []
    for chunk, charset in decode_header(value):
        if isinstance(chunk, bytes):
            parts.append(_decode_bytes(chunk, charset))
        else:
            parts.append(chunk)
    return "".join(parts)


def _extract_body(msg: Message) -> str:
    text_parts: list[str] = []
    html_parts: list[str] = []

    if msg.is_multipart():
        for part in msg.walk():
            content_type = part.get_content_type()
            disposition = str(part.get("Content-Disposition", ""))
            if "attachment" in disposition:
                continue
            payload = part.get_payload(decode=True)
            if not payload:
                continue
            charset = part.get_content_charset()
            decoded = _decode_bytes(payload, charset)
            if content_type == "text/plain":
                text_parts.append(decoded)
            elif content_type == "text/html":
                html_parts.append(decoded)
    else:
        payload = msg.get_payload(decode=True)
        if payload:
            decoded = _decode_bytes(payload, msg.get_content_charset())
            if msg.get_content_type() == "text/html":
                html_parts.append(decoded)
            else:
                text_parts.append(decoded)

    if text_parts:
        return "\n".join(text_parts)
    if html_parts:
        raw = "\n".join(html_parts)
        return re.sub(r"<[^>]+>", " ", raw)
    return ""


class NetEaseImapClient:
    """IMAP 邮箱客户端（网易 / QQ 等）"""

    def __init__(self, config: EmailConfig, imap_timeout: int = 120):
        self.config = config
        self.imap_timeout = imap_timeout
        self._conn: imaplib.IMAP4_SSL | None = None
        self._junk_folder: str | None = None

    def connect(self) -> None:
        log.info("连接邮箱 %s (%s)", self.config.address, self.config.imap_host)
        self._conn = imaplib.IMAP4_SSL(self.config.imap_host, 993)
        if self._conn.sock:
            self._conn.sock.settimeout(self.imap_timeout)
        self._conn.login(self.config.address, self.config.auth_code)
        if self.config.needs_imap_id:
            self._send_client_id()
        log.info("邮箱登录成功 %s", self.config.address)

    def _send_client_id(self) -> None:
        """向网易服务器声明客户端身份，避免 Unsafe Login 错误"""
        typ, dat = self._conn._simple_command(
            "ID",
            '("name" "opencmail" "version" "1.0.0" "vendor" "opencmail")',
        )
        if typ != "OK":
            raise RuntimeError(f"IMAP ID 失败: {dat}")

    def close(self) -> None:
        if self._conn:
            try:
                self._conn.logout()
                log.info("断开邮箱连接 %s", self.config.address)
            except Exception as e:
                log.warning("断开连接异常 %s: %s", self.config.address, e)
            self._conn = None

    def __enter__(self) -> NetEaseImapClient:
        self.connect()
        return self

    def __exit__(self, *args: object) -> None:
        self.close()

    @property
    def conn(self) -> imaplib.IMAP4_SSL:
        if not self._conn:
            raise RuntimeError("未连接邮箱，请先调用 connect()")
        return self._conn

    def _select_folder(self, folder: str = "INBOX") -> None:
        status, data = self.conn.select(folder)
        if status != "OK":
            detail = data[0].decode("utf-8", errors="replace") if data else ""
            raise RuntimeError(f"无法打开邮箱文件夹: {folder} ({detail})")

    def find_junk_folder(self) -> str | None:
        if self._junk_folder:
            return self._junk_folder

        status, folders = self.conn.list()
        if status != "OK" or not folders:
            return None

        folder_names: list[str] = []
        for item in folders:
            if not item:
                continue
            decoded = item.decode("utf-8", errors="replace")
            # 格式示例: (\HasNoChildren) "/" "INBOX"
            match = re.search(r'"([^"]+)"\s*$', decoded)
            if match:
                folder_names.append(match.group(1))

        for candidate in JUNK_FOLDER_CANDIDATES:
            for name in folder_names:
                if candidate.lower() in name.lower() or name == candidate:
                    self._junk_folder = name
                    return name
        return None

    def get_inbox_uid_list(self) -> list[bytes]:
        self._select_folder("INBOX")
        status, data = self.conn.uid("search", None, "ALL")
        if status != "OK" or not data or not data[0]:
            return []
        return data[0].split()

    def inbox_count(self) -> int:
        return len(self.get_inbox_uid_list())

    def fetch_uids(self, uids: list[bytes]) -> list[MailItem]:
        items: list[MailItem] = []
        total = len(uids)
        for index, uid in enumerate(uids, 1):
            if index == 1 or index == total or index % 10 == 0:
                log.info(
                    "拉取邮件进度 %d/%d account=%s",
                    index,
                    total,
                    self.config.address,
                )
            item = self._fetch_one(uid)
            if item:
                items.append(item)
        return items

    def fetch_inbox(self, limit: int | None = 50) -> list[MailItem]:
        uids = self.get_inbox_uid_list()
        total = len(uids)
        if limit is not None and limit > 0:
            uids = uids[-limit:]

        items = self.fetch_uids(uids)
        if limit is None or limit <= 0:
            log.info(
                "拉取收件箱全部 %d 封邮件 (共 %d 封) account=%s",
                len(items),
                total,
                self.config.address,
            )
        else:
            log.info(
                "拉取收件箱 %d 封邮件 (limit=%d, 共 %d 封) account=%s",
                len(items),
                limit,
                total,
                self.config.address,
            )
        return items

    def _fetch_one(self, uid: bytes) -> MailItem | None:
        try:
            status, data = self.conn.uid("fetch", uid, "(RFC822)")
            if status != "OK" or not data or not data[0]:
                return None

            raw = data[0][1]
            if not isinstance(raw, bytes):
                return None

            msg = email.message_from_bytes(raw)
            return MailItem(
                uid=uid.decode(),
                subject=_decode_mime_header(msg.get("Subject")),
                sender=_decode_mime_header(msg.get("From")),
                date=_decode_mime_header(msg.get("Date")),
                body=_extract_body(msg),
            )
        except Exception as e:
            log.warning("拉取邮件失败 uid=%s: %s", uid.decode(errors="replace"), e)
            return None

    def move_to_junk(self, uids: Iterable[str]) -> int:
        junk = self.find_junk_folder()
        if not junk:
            raise RuntimeError("未找到垃圾邮件文件夹，无法标记")

        self._select_folder("INBOX")
        uid_list = ",".join(uids)
        if not uid_list:
            return 0

        # COPY 到垃圾邮件夹，再删除原邮件
        status, _ = self.conn.uid("copy", uid_list, junk)
        if status != "OK":
            raise RuntimeError("移动邮件到垃圾邮件夹失败")

        status, _ = self.conn.uid("store", uid_list, "+FLAGS", r"(\Deleted)")
        if status != "OK":
            raise RuntimeError("标记删除失败")

        self.conn.expunge()
        count = len(list(uids))
        log.info("移动 %d 封邮件到垃圾邮件夹 (%s) account=%s", count, junk, self.config.address)
        return count

    def delete_uids(self, uids: Iterable[str]) -> int:
        self._select_folder("INBOX")
        uid_list = ",".join(uids)
        if not uid_list:
            return 0

        status, _ = self.conn.uid("store", uid_list, "+FLAGS", r"(\Deleted)")
        if status != "OK":
            raise RuntimeError("标记删除失败")

        self.conn.expunge()
        count = len(list(uids))
        log.info("永久删除 %d 封邮件 account=%s", count, self.config.address)
        return count
