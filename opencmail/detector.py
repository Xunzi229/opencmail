from __future__ import annotations

import json
import re
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass

from openai import OpenAI

from opencmail.config import DetectionConfig, OpenAIConfig
from opencmail.imap_client import MailItem
from opencmail.logger import get_logger

log = get_logger("detector")

SYSTEM_PROMPT = """你是一个邮件安全分析助手。根据邮件主题、发件人和正文，判断该邮件是否为垃圾邮件。

垃圾邮件特征包括但不限于：
- 钓鱼、诈骗、虚假中奖、冒充官方
- 大量广告推销、无意义营销
- 可疑链接、要求提供密码/验证码
- 乱码、可疑附件诱导

正常邮件特征：
- 个人或工作往来、订单通知、验证码（少量）、订阅内容等

请严格以 JSON 回复，格式：
{"is_spam": true/false, "confidence": 0.0-1.0, "reason": "简短中文原因"}
只输出 JSON，不要其他内容。"""


@dataclass
class DetectionResult:
    uid: str
    subject: str
    sender: str
    is_spam: bool
    confidence: float
    reason: str
    stage: str = "llm"  # trusted | empty_body | llm


class SpamDetector:
    def __init__(self, openai_config: OpenAIConfig, detection_config: DetectionConfig):
        self.openai_config = openai_config
        self.detection_config = detection_config
        self.client = OpenAI(
            api_key=openai_config.api_key,
            base_url=openai_config.base_url,
            timeout=detection_config.request_timeout,
        )

    def detect_one(self, mail: MailItem) -> DetectionResult:
        log.info(
            "大模型检测开始 uid=%s subject=%s",
            mail.uid,
            mail.subject[:60],
        )
        body = mail.body[: self.detection_config.body_max_chars]
        user_content = (
            f"主题: {mail.subject}\n"
            f"发件人: {mail.sender}\n"
            f"日期: {mail.date}\n"
            f"正文:\n{body}"
        )

        try:
            response = self.client.chat.completions.create(
                model=self.openai_config.model,
                messages=[
                    {"role": "system", "content": SYSTEM_PROMPT},
                    {"role": "user", "content": user_content},
                ],
                temperature=0.1,
            )
            text = response.choices[0].message.content or ""
            parsed = self._parse_response(text)
        except Exception as e:
            log.error(
                "大模型检测失败 uid=%s subject=%s: %s",
                mail.uid,
                mail.subject[:60],
                e,
            )
            return DetectionResult(
                uid=mail.uid,
                subject=mail.subject,
                sender=mail.sender,
                is_spam=False,
                confidence=0.0,
                reason=f"检测超时或 API 异常: {e}",
            )

        return DetectionResult(
            uid=mail.uid,
            subject=mail.subject,
            sender=mail.sender,
            is_spam=parsed["is_spam"],
            confidence=parsed["confidence"],
            reason=parsed["reason"],
        )

    def detect_batch(self, mails: list[MailItem]) -> list[DetectionResult]:
        if not mails:
            return []
        workers = min(self.detection_config.concurrent_workers, len(mails))
        log.info(
            "大模型检测 %d 封邮件 workers=%d model=%s",
            len(mails),
            workers,
            self.openai_config.model,
        )
        if workers <= 1:
            return [self._detect_and_log(mail) for mail in mails]

        results: list[DetectionResult] = []
        with ThreadPoolExecutor(max_workers=workers) as executor:
            for result in executor.map(self._detect_and_log, mails):
                results.append(result)
        return results

    def _detect_and_log(self, mail: MailItem) -> DetectionResult:
        result = self.detect_one(mail)
        log.info(
            "检测结果 uid=%s spam=%s subject=%s sender=%s reason=%s",
            result.uid,
            result.is_spam,
            result.subject[:80],
            result.sender,
            result.reason,
        )
        return result

    def _parse_response(self, text: str) -> dict:
        text = text.strip()
        # 尝试提取 JSON 块
        match = re.search(r"\{.*\}", text, re.DOTALL)
        if match:
            text = match.group(0)
        try:
            data = json.loads(text)
            return {
                "is_spam": bool(data.get("is_spam", False)),
                "confidence": float(data.get("confidence", 0.5)),
                "reason": str(data.get("reason", "")),
            }
        except (json.JSONDecodeError, TypeError, ValueError):
            # 降级：关键词判断
            lower = text.lower()
            is_spam = "true" in lower and "is_spam" in lower
            return {
                "is_spam": is_spam,
                "confidence": 0.5,
                "reason": "模型返回格式异常，已尽力解析",
            }
