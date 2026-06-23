from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path

from opencmail.config import AutoLearnConfig
from opencmail.detector import DetectionResult
from opencmail.imap_client import MailItem
from opencmail.mail_utils import normalize_subject, parse_sender_address
from opencmail.logger import get_logger

log = get_logger("learned")


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


@dataclass
class LearnEntry:
    consecutive_normal: int = 0
    learned: bool = False
    learned_at: str | None = None
    last_seen: str | None = None
    counted_uids: list[str] = field(default_factory=list)


@dataclass
class AccountLearned:
    senders: dict[str, LearnEntry] = field(default_factory=dict)
    subjects: dict[str, LearnEntry] = field(default_factory=dict)
    spam_senders: dict[str, LearnEntry] = field(default_factory=dict)
    # 已参与过自动学习的邮件 UID，同一封邮件重复扫描不再计数
    scanned_uids: list[str] = field(default_factory=list)


class LearnedStore:
    """持久化学习规则：白名单（正常）与黑名单（垃圾发件人）"""

    def __init__(self, config: AutoLearnConfig):
        self.config = config
        self.path = Path(config.storage)
        self._data: dict[str, AccountLearned] = {}
        if config.enabled:
            self.load()

    def load(self) -> None:
        if not self.path.exists():
            self._data = {}
            return
        text = self.path.read_text(encoding="utf-8").strip()
        if not text:
            log.warning("学习白名单文件为空，将重新初始化: %s", self.path)
            self._data = {}
            return
        try:
            raw = json.loads(text)
        except json.JSONDecodeError:
            log.warning("学习白名单文件损坏，将重新初始化: %s", self.path)
            self._data = {}
            return
        self._data = {}
        for account, body in (raw.get("accounts") or {}).items():
            acc = AccountLearned(
                scanned_uids=body.get("scanned_uids") or [],
            )
            for sender, item in (body.get("senders") or {}).items():
                acc.senders[sender] = LearnEntry(
                    consecutive_normal=item.get("consecutive_normal", 0),
                    learned=item.get("learned", False),
                    learned_at=item.get("learned_at"),
                    last_seen=item.get("last_seen"),
                    counted_uids=item.get("counted_uids") or [],
                )
            for subject, item in (body.get("subjects") or {}).items():
                acc.subjects[subject] = LearnEntry(
                    consecutive_normal=item.get("consecutive_normal", 0),
                    learned=item.get("learned", False),
                    learned_at=item.get("learned_at"),
                    last_seen=item.get("last_seen"),
                    counted_uids=item.get("counted_uids") or [],
                )
            for sender, item in (body.get("spam_senders") or {}).items():
                acc.spam_senders[sender] = LearnEntry(
                    consecutive_normal=item.get("consecutive_spam", item.get("consecutive_normal", 0)),
                    learned=item.get("learned", False),
                    learned_at=item.get("learned_at"),
                    last_seen=item.get("last_seen"),
                    counted_uids=item.get("counted_uids") or [],
                )
            self._data[account] = acc

    def save(self) -> None:
        if not self.config.enabled:
            return
        payload = {
            "version": 1,
            "accounts": {
                account: {
                    "senders": {
                        k: {
                            "consecutive_normal": v.consecutive_normal,
                            "learned": v.learned,
                            "learned_at": v.learned_at,
                            "last_seen": v.last_seen,
                            "counted_uids": v.counted_uids,
                        }
                        for k, v in acc.senders.items()
                    },
                    "subjects": {
                        k: {
                            "consecutive_normal": v.consecutive_normal,
                            "learned": v.learned,
                            "learned_at": v.learned_at,
                            "last_seen": v.last_seen,
                            "counted_uids": v.counted_uids,
                        }
                        for k, v in acc.subjects.items()
                    },
                    "spam_senders": {
                        k: {
                            "consecutive_spam": v.consecutive_normal,
                            "learned": v.learned,
                            "learned_at": v.learned_at,
                            "last_seen": v.last_seen,
                            "counted_uids": v.counted_uids,
                        }
                        for k, v in acc.spam_senders.items()
                    },
                    "scanned_uids": acc.scanned_uids,
                }
                for account, acc in self._data.items()
            },
        }
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.path.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
        log.debug("学习白名单已保存 %s", self.path)

    def _account(self, account: str) -> AccountLearned:
        if account not in self._data:
            self._data[account] = AccountLearned()
        return self._data[account]

    def is_sender_learned(self, account: str, sender: str) -> bool:
        if not self.config.enabled:
            return False
        addr = parse_sender_address(sender)
        entry = self._account(account).senders.get(addr)
        return bool(entry and entry.learned)

    def is_sender_spam_learned(self, account: str, sender: str) -> bool:
        if not self.config.enabled:
            return False
        addr = parse_sender_address(sender)
        entry = self._account(account).spam_senders.get(addr)
        return bool(entry and entry.learned)

    def is_subject_learned(self, account: str, subject: str) -> bool:
        if not self.config.enabled:
            return False
        key = normalize_subject(subject)
        if not key:
            return False
        entry = self._account(account).subjects.get(key)
        return bool(entry and entry.learned)

    def list_learned(self, account: str | None = None) -> dict[str, dict[str, list[str]]]:
        accounts = [account] if account else list(self._data.keys())
        result: dict[str, dict[str, list[str]]] = {}
        for acc in accounts:
            data = self._data.get(acc)
            if not data:
                continue
            result[acc] = {
                "senders": [k for k, v in data.senders.items() if v.learned],
                "subjects": [k for k, v in data.subjects.items() if v.learned],
                "spam_senders": [k for k, v in data.spam_senders.items() if v.learned],
            }
        return result

    def _is_uid_scanned(self, acc: AccountLearned, uid: str) -> bool:
        return uid in acc.scanned_uids

    def _mark_uid_scanned(self, acc: AccountLearned, uid: str) -> None:
        if uid in acc.scanned_uids:
            return
        acc.scanned_uids.append(uid)
        if len(acc.scanned_uids) > 5000:
            acc.scanned_uids = acc.scanned_uids[-5000:]

    def record_scan(
        self,
        account: str,
        mails: list[MailItem],
        results: list[DetectionResult],
    ) -> list[str]:
        """根据本次扫描结果更新学习计数，返回新固化的规则"""
        if not self.config.enabled:
            return []

        mail_by_uid = {m.uid: m for m in mails}
        acc = self._account(account)
        newly: list[str] = []

        for result in results:
            mail = mail_by_uid.get(result.uid)
            if not mail:
                continue

            sender = parse_sender_address(mail.sender)
            subject = normalize_subject(mail.subject)

            # 仅大模型判定的邮件参与学习；同一 UID 全局只计数一次
            if result.stage != "llm":
                continue
            if self._is_uid_scanned(acc, result.uid):
                log.debug("跳过已参与学习的邮件 uid=%s", result.uid)
                continue

            if result.is_spam:
                self._reset_entry(acc.senders, sender)
                if subject:
                    self._reset_entry(acc.subjects, subject)
                if sender and self._bump_spam(acc.spam_senders, sender, result.uid):
                    newly.append(f"垃圾发件人 {sender}")
            else:
                if sender:
                    self._reset_spam_entry(acc.spam_senders, sender)
                if sender and self._bump(acc.senders, sender, result.uid):
                    newly.append(f"发件人 {sender}")
                if subject and self._bump(acc.subjects, subject, result.uid):
                    newly.append(f"主题 {subject[:40]}")

            self._mark_uid_scanned(acc, result.uid)

        if newly:
            self.save()
        else:
            self.save()
        return newly

    def _bump(self, bucket: dict[str, LearnEntry], key: str, uid: str) -> bool:
        entry = bucket.get(key)
        if entry and entry.learned:
            entry.last_seen = _now_iso()
            return False

        if not entry:
            entry = LearnEntry()
            bucket[key] = entry

        if uid in entry.counted_uids:
            return False

        entry.counted_uids.append(uid)
        if len(entry.counted_uids) > 200:
            entry.counted_uids = entry.counted_uids[-200:]

        entry.consecutive_normal += 1
        entry.last_seen = _now_iso()

        if entry.consecutive_normal >= self.config.consecutive_normal:
            entry.learned = True
            entry.learned_at = _now_iso()
            return True
        return False

    def _bump_spam(self, bucket: dict[str, LearnEntry], key: str, uid: str) -> bool:
        entry = bucket.get(key)
        if entry and entry.learned:
            entry.last_seen = _now_iso()
            return False

        if not entry:
            entry = LearnEntry()
            bucket[key] = entry

        if uid in entry.counted_uids:
            return False

        entry.counted_uids.append(uid)
        if len(entry.counted_uids) > 200:
            entry.counted_uids = entry.counted_uids[-200:]

        entry.consecutive_normal += 1
        entry.last_seen = _now_iso()

        threshold = self.config.consecutive_spam
        if entry.consecutive_normal >= threshold:
            entry.learned = True
            entry.learned_at = _now_iso()
            log.info("固化垃圾发件人黑名单: %s", key)
            return True
        return False

    def _reset_spam_entry(self, bucket: dict[str, LearnEntry], key: str) -> None:
        if not key or key not in bucket:
            return
        entry = bucket[key]
        if entry.learned:
            log.info("移除垃圾发件人黑名单（出现正常邮件）: %s", key)
            del bucket[key]
        else:
            entry.consecutive_normal = 0
            entry.counted_uids.clear()

    def _reset_entry(self, bucket: dict[str, LearnEntry], key: str) -> None:
        if not key or key not in bucket:
            return
        entry = bucket[key]
        if entry.learned:
            log.info("移除学习白名单规则（出现垃圾邮件）: %s", key)
            del bucket[key]
        else:
            entry.consecutive_normal = 0
            entry.counted_uids.clear()
