from __future__ import annotations

import json
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from pathlib import Path

from opencmail.config import SpamQueueConfig
from opencmail.detector import DetectionResult
from opencmail.imap_client import MailItem
from opencmail.logger import get_logger
from opencmail.prefilter import is_trusted_sender

log = get_logger("spam_queue")


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


@dataclass
class SpamQueueItem:
    id: str
    account: str
    uid: str
    subject: str
    sender: str
    date: str
    body: str
    reason: str
    stage: str
    confidence: float
    detected_at: str


class SpamQueue:
    """待确认垃圾邮件队列，持久化到本地文件"""

    def __init__(self, config: SpamQueueConfig, body_max_chars: int = 2000):
        self.config = config
        self.body_max_chars = body_max_chars
        self.path = Path(config.storage)
        self._items: list[SpamQueueItem] = []
        self._next_id = 1
        self.load()

    def load(self) -> None:
        if not self.path.exists():
            self._items = []
            self._next_id = 1
            return
        text = self.path.read_text(encoding="utf-8").strip()
        if not text:
            log.warning("垃圾邮件队列为空，将重新初始化: %s", self.path)
            self._items = []
            self._next_id = 1
            return
        try:
            raw = json.loads(text)
        except json.JSONDecodeError:
            log.warning("垃圾邮件队列文件损坏，将重新初始化: %s", self.path)
            self._items = []
            self._next_id = 1
            return
        self._items = [SpamQueueItem(**item) for item in raw.get("items", [])]
        self._next_id = raw.get("next_id", 1)
        if self._items:
            max_id = max(int(i.id) for i in self._items if i.id.isdigit())
            self._next_id = max(self._next_id, max_id + 1)

    def save(self) -> None:
        payload = {
            "version": 1,
            "next_id": self._next_id,
            "items": [asdict(i) for i in self._items],
        }
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.path.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
        log.debug("垃圾邮件队列已保存 %s", self.path)

    def _key(self, account: str, uid: str) -> tuple[str, str]:
        return account, uid

    def has_pending(self, account: str, uid: str) -> bool:
        key = self._key(account, uid)
        return any(self._key(i.account, i.uid) == key for i in self._items)

    def add(
        self,
        account: str,
        mail: MailItem,
        result: DetectionResult,
    ) -> bool:
        if self.has_pending(account, mail.uid):
            return False

        body = mail.body[: self.body_max_chars]
        item = SpamQueueItem(
            id=str(self._next_id),
            account=account,
            uid=mail.uid,
            subject=mail.subject,
            sender=mail.sender,
            date=mail.date,
            body=body,
            reason=result.reason,
            stage=result.stage,
            confidence=result.confidence,
            detected_at=_now_iso(),
        )
        self._next_id += 1
        self._items.append(item)
        self.save()
        log.info(
            "记录垃圾邮件 id=%s account=%s uid=%s subject=%s",
            item.id,
            account,
            mail.uid,
            mail.subject[:60],
        )
        return True

    def add_from_scan(
        self,
        account: str,
        mails: list[MailItem],
        results: list[DetectionResult],
        trusted_senders: list[str] | None = None,
    ) -> int:
        mail_by_uid = {m.uid: m for m in mails}
        added = 0
        for result in results:
            if not result.is_spam:
                continue
            mail = mail_by_uid.get(result.uid)
            if not mail:
                continue
            if trusted_senders and is_trusted_sender(mail.sender, trusted_senders):
                log.info(
                    "跳过记录垃圾邮件(白名单发件人): uid=%s sender=%s",
                    mail.uid,
                    mail.sender,
                )
                continue
            if self.add(account, mail, result):
                added += 1
        return added

    def purge_trusted_senders(self, trusted_rules: list[str]) -> list[SpamQueueItem]:
        """从待删队列移除命中白名单的发件人邮件"""
        if not trusted_rules:
            return []
        removed: list[SpamQueueItem] = []
        kept: list[SpamQueueItem] = []
        for item in self._items:
            if is_trusted_sender(item.sender, trusted_rules):
                removed.append(item)
            else:
                kept.append(item)
        if removed:
            self._items = kept
            self.save()
            for item in removed:
                log.info(
                    "移出待删队列(白名单): id=%s sender=%s subject=%s",
                    item.id,
                    item.sender,
                    item.subject[:60],
                )
        return removed

    def list_items(self, account: str | None = None) -> list[SpamQueueItem]:
        if not account:
            return list(self._items)
        return [i for i in self._items if i.account == account]

    def get(self, item_id: str) -> SpamQueueItem | None:
        for item in self._items:
            if item.id == item_id:
                return item
        return None

    def remove(self, item_ids: list[str]) -> list[SpamQueueItem]:
        id_set = set(item_ids)
        removed = [i for i in self._items if i.id in id_set]
        self._items = [i for i in self._items if i.id not in id_set]
        if removed:
            self.save()
        return removed

    def remove_by_uids(self, account: str, uids: list[str]) -> list[SpamQueueItem]:
        uid_set = set(uids)
        removed = [i for i in self._items if i.account == account and i.uid in uid_set]
        self._items = [i for i in self._items if not (i.account == account and i.uid in uid_set)]
        if removed:
            self.save()
        return removed

    def pending_count(self, account: str | None = None) -> int:
        return len(self.list_items(account))
