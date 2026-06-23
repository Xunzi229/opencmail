from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml

# IMAP 服务器（按 provider 映射）
IMAP_HOSTS = {
    "126": "imap.126.com",
    "163": "imap.163.com",
    "yeah": "imap.yeah.net",
    "188": "imap.188.com",
    "qq": "imap.qq.com",
}

# 网易邮箱要求在 SELECT 前发送 IMAP ID 命令
NETEASE_PROVIDERS = frozenset({"126", "163", "yeah", "188"})

JUNK_FOLDER_CANDIDATES = ("垃圾邮件", "Junk", "Spam", "垃圾箱")


@dataclass
class EmailConfig:
    address: str
    auth_code: str
    provider: str = "126"
    name: str | None = None

    @property
    def label(self) -> str:
        return self.name or self.address

    @property
    def imap_host(self) -> str:
        host = IMAP_HOSTS.get(self.provider)
        if not host:
            raise ValueError(f"不支持的邮箱类型: {self.provider}，可选: {list(IMAP_HOSTS)}")
        return host

    @property
    def needs_imap_id(self) -> bool:
        return self.provider in NETEASE_PROVIDERS


def _parse_email_config(raw: dict[str, Any]) -> EmailConfig:
    return EmailConfig(
        address=raw["address"],
        auth_code=raw["auth_code"],
        provider=raw.get("provider", "126"),
        name=raw.get("name"),
    )


def _parse_accounts(raw: dict[str, Any]) -> list[EmailConfig]:
    accounts_raw = raw.get("accounts")
    if accounts_raw:
        if not isinstance(accounts_raw, list) or not accounts_raw:
            raise ValueError("accounts 必须是非空列表")
        return [_parse_email_config(item) for item in accounts_raw]

    email_raw = raw.get("email")
    if email_raw:
        return [_parse_email_config(email_raw)]

    raise ValueError("配置中需包含 accounts 列表或 email 单账户配置")


@dataclass
class OpenAIConfig:
    api_key: str
    base_url: str = "https://api.openai.com/v1"
    model: str = "gpt-4o-mini"


@dataclass
class DetectionConfig:
    batch_size: int = 50
    body_max_chars: int = 2000
    concurrent_workers: int = 5
    request_timeout: int = 120  # 大模型 API 超时（秒）
    imap_timeout: int = 120  # IMAP 读写超时（秒）


@dataclass
class AutoLearnConfig:
    enabled: bool = True
    consecutive_normal: int = 3
    consecutive_spam: int = 3
    storage: str = "learned_whitelist.json"


@dataclass
class PrefilterConfig:
    trusted_senders: list[str]
    empty_body_as_spam: bool = True
    auto_learn: AutoLearnConfig | None = None


@dataclass
class SpamQueueConfig:
    storage: str = "spam_queue.json"


@dataclass
class LoggingConfig:
    enabled: bool = True
    level: str = "INFO"
    dir: str = "logs"
    file_prefix: str = "opencmail"
    console: bool = True


@dataclass
class AppConfig:
    accounts: list[EmailConfig]
    openai: OpenAIConfig
    detection: DetectionConfig
    prefilter: PrefilterConfig
    logging: LoggingConfig
    spam_queue: SpamQueueConfig

    @property
    def email(self) -> EmailConfig:
        """兼容单账户用法，返回第一个账户"""
        return self.accounts[0]


def resolve_accounts(cfg: AppConfig, names: tuple[str, ...] | None = None) -> list[EmailConfig]:
    if not names:
        return cfg.accounts

    selected: list[EmailConfig] = []
    for name in names:
        matched = [a for a in cfg.accounts if a.label == name or a.address == name]
        if not matched:
            available = ", ".join(a.label for a in cfg.accounts)
            raise ValueError(f"未找到账户: {name}，可用: {available}")
        selected.extend(matched)
    return selected


def load_config(path: str | Path = "config.yaml") -> AppConfig:
    config_path = Path(path)
    if not config_path.exists():
        raise FileNotFoundError(
            f"配置文件不存在: {config_path}，请复制 config.example.yaml 为 config.yaml 并填写"
        )

    with config_path.open(encoding="utf-8") as f:
        raw: dict[str, Any] = yaml.safe_load(f) or {}

    openai_raw = raw.get("openai") or {}
    detection_raw = raw.get("detection") or {}
    prefilter_raw = raw.get("prefilter") or {}
    auto_learn_raw = prefilter_raw.get("auto_learn") or {}
    logging_raw = raw.get("logging") or {}
    spam_queue_raw = raw.get("spam_queue") or {}

    return AppConfig(
        accounts=_parse_accounts(raw),
        openai=OpenAIConfig(
            api_key=openai_raw["api_key"],
            base_url=openai_raw.get("base_url", "https://api.openai.com/v1"),
            model=openai_raw.get("model", "gpt-4o-mini"),
        ),
        detection=DetectionConfig(
            batch_size=detection_raw.get("batch_size", 50),
            body_max_chars=detection_raw.get("body_max_chars", 2000),
            concurrent_workers=detection_raw.get("concurrent_workers", 5),
            request_timeout=detection_raw.get("request_timeout", 120),
            imap_timeout=detection_raw.get("imap_timeout", 120),
        ),
        prefilter=PrefilterConfig(
            trusted_senders=prefilter_raw.get("trusted_senders") or [],
            empty_body_as_spam=prefilter_raw.get("empty_body_as_spam", True),
            auto_learn=AutoLearnConfig(
                enabled=auto_learn_raw.get("enabled", True),
                consecutive_normal=auto_learn_raw.get("consecutive_normal", 3),
                consecutive_spam=auto_learn_raw.get("consecutive_spam", 3),
                storage=auto_learn_raw.get("storage", "learned_whitelist.json"),
            ),
        ),
        logging=LoggingConfig(
            enabled=logging_raw.get("enabled", True),
            level=logging_raw.get("level", "INFO"),
            dir=logging_raw.get("dir", "logs"),
            file_prefix=logging_raw.get("file_prefix", "opencmail"),
            console=logging_raw.get("console", True),
        ),
        spam_queue=SpamQueueConfig(
            storage=spam_queue_raw.get("storage", "spam_queue.json"),
        ),
    )
