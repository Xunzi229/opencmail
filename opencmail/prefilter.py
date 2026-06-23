from __future__ import annotations

import re
from concurrent.futures import FIRST_COMPLETED, ThreadPoolExecutor, wait
from dataclasses import dataclass
from time import monotonic

from opencmail.config import PrefilterConfig
from opencmail.detector import DetectionResult, SpamDetector
from opencmail.imap_client import MailItem
from opencmail.learned import LearnedStore
from opencmail.logger import get_logger
from opencmail.mail_utils import parse_sender_address

log = get_logger("prefilter")
WAIT_LOG_INTERVAL_SECONDS = 10
DETECTION_TIMEOUT_GRACE_SECONDS = 10


@dataclass
class PrefilterVerdict:
    action: str  # trusted | learned | spam | llm
    reason: str = ""


def _normalize_rule(rule: str) -> str:
    return rule.lower().strip()


def is_trusted_sender(sender: str, trusted_rules: list[str]) -> bool:
    if not trusted_rules:
        return False

    addr = parse_sender_address(sender)
    domain = addr.rsplit("@", 1)[-1] if "@" in addr else ""

    for rule in trusted_rules:
        raw = _normalize_rule(rule)
        if not raw:
            continue
        # *@boohee.com 匹配该域名下任意邮箱
        if raw.startswith("*@"):
            rule_domain = raw[2:]
            if domain == rule_domain or domain.endswith("." + rule_domain):
                return True
            continue
        normalized = raw.lstrip("@")
        if "@" in normalized:
            if addr == normalized:
                return True
        elif domain == normalized or domain.endswith("." + normalized):
            return True
    return False


def has_meaningful_body(body: str) -> bool:
    text = re.sub(r"\s+", "", body)
    return bool(text)


class Prefilter:
    def __init__(
        self,
        config: PrefilterConfig,
        learned: LearnedStore | None = None,
        account: str | None = None,
    ):
        self.config = config
        self.learned = learned
        self.account = account

    def classify(self, mail: MailItem) -> PrefilterVerdict:
        if is_trusted_sender(mail.sender, self.config.trusted_senders):
            return PrefilterVerdict(
                action="trusted",
                reason="可信发件人，跳过大模型检测",
            )

        if self.learned and self.account:
            if self.learned.is_sender_spam_learned(self.account, mail.sender):
                return PrefilterVerdict(
                    action="learned_spam",
                    reason="已学习垃圾发件人，跳过大模型检测",
                )
            if self.learned.is_sender_learned(self.account, mail.sender):
                return PrefilterVerdict(
                    action="learned",
                    reason="已学习白名单发件人，跳过大模型检测",
                )
            if self.learned.is_subject_learned(self.account, mail.subject):
                return PrefilterVerdict(
                    action="learned",
                    reason="已学习白名单主题，跳过大模型检测",
                )

        if self.config.empty_body_as_spam and not has_meaningful_body(mail.body):
            return PrefilterVerdict(
                action="spam",
                reason="邮件无正文，程序预过滤标记为垃圾邮件",
            )

        return PrefilterVerdict(action="llm")


def _result_from_prefilter(mail: MailItem, verdict: PrefilterVerdict) -> DetectionResult:
    is_spam = verdict.action in ("spam", "learned_spam")
    stage = "empty_body" if verdict.action == "spam" else verdict.action
    return DetectionResult(
        uid=mail.uid,
        subject=mail.subject,
        sender=mail.sender,
        is_spam=is_spam,
        confidence=1.0,
        reason=verdict.reason,
        stage=stage,
    )


def _result_from_exception(mail: MailItem, reason: str) -> DetectionResult:
    return DetectionResult(
        uid=mail.uid,
        subject=mail.subject,
        sender=mail.sender,
        is_spam=False,
        confidence=0.0,
        reason=reason,
        stage="llm",
    )


def _log_detection_result(result: DetectionResult) -> None:
    log.info(
        "检测结果 uid=%s spam=%s subject=%s sender=%s reason=%s",
        result.uid,
        result.is_spam,
        result.subject[:80],
        result.sender,
        result.reason,
    )


def _detect_wave(detector: SpamDetector, wave: list[MailItem]) -> list[DetectionResult]:
    timeout = detector.detection_config.request_timeout + DETECTION_TIMEOUT_GRACE_SECONDS
    deadline = monotonic() + timeout
    results: list[DetectionResult] = []
    executor = ThreadPoolExecutor(max_workers=min(detector.detection_config.concurrent_workers, len(wave)))
    futures = {executor.submit(detector.detect_one, mail): mail for mail in wave}
    pending = set(futures)
    next_wait_log = monotonic() + WAIT_LOG_INTERVAL_SECONDS

    try:
        while pending:
            remaining = deadline - monotonic()
            if remaining <= 0:
                break

            done, pending = wait(
                pending,
                timeout=min(1, remaining),
                return_when=FIRST_COMPLETED,
            )
            for future in done:
                mail = futures[future]
                try:
                    result = future.result()
                except Exception as e:
                    log.error(
                        "大模型检测线程异常 uid=%s subject=%s: %s",
                        mail.uid,
                        mail.subject[:60],
                        e,
                    )
                    result = _result_from_exception(mail, f"检测线程异常: {e}")
                result.stage = "llm"
                results.append(result)
                _log_detection_result(result)

            now = monotonic()
            if pending and now >= next_wait_log:
                waiting = [f"{futures[future].uid}:{futures[future].subject[:30]}" for future in pending]
                log.warning(
                    "大模型检测仍在等待 %d 封，已等待约 %.0f 秒: %s",
                    len(pending),
                    timeout - max(deadline - now, 0),
                    "；".join(waiting),
                )
                next_wait_log = now + WAIT_LOG_INTERVAL_SECONDS

        if pending:
            waiting = [f"{futures[future].uid}:{futures[future].subject[:30]}" for future in pending]
            log.error(
                "大模型检测波次超时，跳过 %d 封: %s",
                len(pending),
                "；".join(waiting),
            )
            for future in pending:
                future.cancel()
                mail = futures[future]
                result = _result_from_exception(mail, f"大模型检测超过 {timeout} 秒未完成，已跳过")
                results.append(result)
                _log_detection_result(result)
    finally:
        executor.shutdown(wait=False, cancel_futures=True)

    return results


def analyze_mails(
    mails: list[MailItem],
    prefilter: Prefilter,
    detector: SpamDetector,
    learned: LearnedStore | None = None,
    account: str | None = None,
) -> tuple[list[DetectionResult], list[str]]:
    """预过滤后，仅将未决邮件交给大模型检测，并更新学习白名单"""
    results: list[DetectionResult] = []
    need_llm: list[MailItem] = []

    for mail in mails:
        verdict = prefilter.classify(mail)
        if verdict.action == "llm":
            need_llm.append(mail)
        else:
            results.append(_result_from_prefilter(mail, verdict))

    if need_llm:
        log.info("预过滤完成: 跳过大模型 %d 封，待检测 %d 封", len(results), len(need_llm))
        workers = detector.detection_config.concurrent_workers
        pending = list(need_llm)
        newly_learned: list[str] = []

        while pending:
            still_need: list[MailItem] = []
            for mail in pending:
                verdict = prefilter.classify(mail)
                if verdict.action == "llm":
                    still_need.append(mail)
                else:
                    results.append(_result_from_prefilter(mail, verdict))

            if not still_need:
                break

            wave = still_need[:workers]
            remainder = still_need[workers:]
            log.info(
                "本波大模型检测: %d 封 (队列剩余 %d 封)",
                len(wave),
                len(remainder),
            )

            wave_results = _detect_wave(detector, wave)
            results.extend(wave_results)
            if learned and account:
                mail_by_uid = {mail.uid: mail for mail in wave}
                for result in wave_results:
                    mail = mail_by_uid.get(result.uid)
                    if mail:
                        newly_learned.extend(
                            learned.record_scan(account, [mail], [result])
                        )

            pending = remainder
    elif mails:
        log.info("预过滤完成: 全部 %d 封邮件跳过大模型", len(mails))
        newly_learned = []
    else:
        newly_learned = []

    order = {m.uid: i for i, m in enumerate(mails)}
    results.sort(key=lambda r: order.get(r.uid, 0))

    if newly_learned:
        log.info("新固化学习规则: %s", "；".join(newly_learned))

    return results, newly_learned
