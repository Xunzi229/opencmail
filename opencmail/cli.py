from __future__ import annotations

import json
import sys
from datetime import datetime
from email.utils import parsedate_to_datetime
from pathlib import Path
from typing import Any

import click

from opencmail.config import AppConfig, AutoLearnConfig, EmailConfig, load_config, resolve_accounts
from opencmail.detector import DetectionResult, SpamDetector
from opencmail.imap_client import NetEaseImapClient
from opencmail.learned import LearnedStore
from opencmail.logger import get_logger, setup_logging
from opencmail.prefilter import Prefilter, analyze_mails
from opencmail.spam_queue import SpamQueue

log = get_logger("cli")

_STAGE_LABELS = {
    "trusted": "白名单",
    "learned": "已学习",
    "learned_spam": "垃圾发件人",
    "empty_body": "无正文",
    "llm": "模型",
}


def _load_cfg(ctx: click.Context) -> AppConfig:
    cfg = load_config(ctx.obj["config_path"])
    setup_logging(cfg.logging)
    return cfg


def _learned_store(cfg: AppConfig) -> LearnedStore:
    auto_learn = cfg.prefilter.auto_learn or AutoLearnConfig()
    return LearnedStore(auto_learn)


def _spam_queue(cfg: AppConfig) -> SpamQueue:
    return SpamQueue(cfg.spam_queue, body_max_chars=cfg.detection.body_max_chars)


def _imap_client(cfg: AppConfig, acc: EmailConfig) -> NetEaseImapClient:
    return NetEaseImapClient(acc, imap_timeout=cfg.detection.imap_timeout)


def _find_account(cfg: AppConfig, address: str) -> EmailConfig | None:
    for acc in cfg.accounts:
        if acc.address == address:
            return acc
    return None


def _analyze_account(
    cfg: AppConfig,
    acc: EmailConfig,
    mails: list,
    detector: SpamDetector,
    learned: LearnedStore,
) -> tuple[list[DetectionResult], list[str]]:
    prefilter = Prefilter(cfg.prefilter, learned=learned, account=acc.address)
    return analyze_mails(mails, prefilter, detector, learned=learned, account=acc.address)


def _format_result(r: DetectionResult) -> str:
    flag = "垃圾" if r.is_spam else "正常"
    stage = _STAGE_LABELS.get(r.stage, r.stage)
    return f"[{flag}·{stage}] {r.subject[:50]} | {r.sender} | {r.reason}"


def _truncate_text(text: str, max_len: int) -> str:
    if len(text) <= max_len:
        return text
    if max_len <= 3:
        return text[:max_len]
    return text[: max_len - 3] + "..."


def _flat_body(body: str | None) -> str:
    return (body or "").replace("\r\n", " ").replace("\n", " ").replace("\r", " ").strip() or "(无正文)"


def _format_datetime_display(time_str: str) -> str:
    """将邮件日期或 ISO 时间格式化为 YYYY-MM-DD HH:MM:SS（本地时区）"""
    if not time_str:
        return ""
    raw = time_str.strip()
    try:
        if "T" in raw:
            dt = datetime.fromisoformat(raw.replace("Z", "+00:00"))
        else:
            dt = parsedate_to_datetime(raw)
    except (ValueError, TypeError, OverflowError):
        return _truncate_text(raw, 19)
    if dt.tzinfo is not None:
        dt = dt.astimezone().replace(tzinfo=None)
    return dt.strftime("%Y-%m-%d %H:%M:%S")


def _format_spam_list_table(items) -> str:
    headers = ["邮箱", "主题", "时间", "内容"]
    sep = "  "
    rows_data: list[list[str]] = []
    for item in items:
        time_str = _format_datetime_display(item.date or item.detected_at)
        rows_data.append([
            item.sender,
            item.subject or "",
            time_str,
            _flat_body(item.body)[:10],
        ])

    widths = [
        max(len(headers[0]), max((len(r[0]) for r in rows_data), default=0)),
        max(len(headers[1]), max((len(r[1]) for r in rows_data), default=0)),
        19,
        10,
    ]
    lines = [
        sep.join(h.ljust(w) for h, w in zip(headers, widths)),
        sep.join("-" * w for w in widths),
    ]
    for row in rows_data:
        lines.append(sep.join(c.ljust(w) for c, w in zip(row, widths)))
    return "\n".join(lines)


def _log_stats(mails_count: int, results: list[DetectionResult]) -> None:
    trusted = sum(1 for r in results if r.stage == "trusted")
    learned = sum(1 for r in results if r.stage == "learned")
    learned_spam = sum(1 for r in results if r.stage == "learned_spam")
    empty = sum(1 for r in results if r.stage == "empty_body")
    llm = sum(1 for r in results if r.stage == "llm")
    spam = sum(1 for r in results if r.is_spam)
    log.info(
        "预过滤统计: 白名单跳过=%d 已学习跳过=%d 垃圾发件人跳过=%d 无正文=%d 大模型检测=%d 垃圾邮件=%d/%d",
        trusted,
        learned,
        learned_spam,
        empty,
        llm,
        spam,
        mails_count,
    )


def _resolve_fetch_limit(limit: int | None, scan_all: bool, batch_size: int) -> int | None:
    if scan_all:
        return None
    return limit if limit is not None else batch_size


def _account_option(func: Any) -> Any:
    return click.option(
        "--account",
        "-a",
        "accounts",
        multiple=True,
        help="指定账户名称或邮箱地址，可多次使用；默认扫描全部账户",
    )(func)


@click.group()
@click.option("--config", "-c", default="config.yaml", help="配置文件路径")
@click.pass_context
def cli(ctx: click.Context, config: str) -> None:
    """OpenCMail - 网易邮箱垃圾邮件检测工具"""
    ctx.ensure_object(dict)
    ctx.obj["config_path"] = config


@cli.command("accounts")
@click.pass_context
def list_accounts(ctx: click.Context) -> None:
    """列出配置中的所有邮箱账户"""
    cfg = _load_cfg(ctx)
    log.info("列出邮箱账户，共 %d 个", len(cfg.accounts))
    for acc in cfg.accounts:
        log.info("%s <%s> (%s)", acc.label, acc.address, acc.provider)


@cli.command("learned")
@_account_option
@click.pass_context
def list_learned(ctx: click.Context, accounts: tuple[str, ...]) -> None:
    """查看自动学习固化的白名单"""
    cfg = _load_cfg(ctx)
    learned = _learned_store(cfg)
    target = resolve_accounts(cfg, accounts or None)

    for acc in target:
        data = learned.list_learned(acc.address).get(acc.address)
        log.info("=== 账户: %s (%s) ===", acc.label, acc.address)
        if not data:
            log.info("暂无已学习白名单")
            continue
        for s in data.get("senders", []):
            log.info("已学习发件人: %s", s)
        for s in data.get("subjects", []):
            log.info("已学习主题: %s", s)
        for s in data.get("spam_senders", []):
            log.info("已学习垃圾发件人: %s", s)


def _scan_account_mails(
    cfg: AppConfig,
    acc: EmailConfig,
    client: NetEaseImapClient,
    fetch_limit: int | None,
    detector: SpamDetector,
    learned: LearnedStore,
    dry_run: bool,
    queue: SpamQueue,
) -> tuple[list[DetectionResult], int, list[str]]:
    """扫描单个账户，返回 (结果列表, 新记录垃圾数, 新固化规则)"""
    chunk = cfg.detection.batch_size
    all_results: list[DetectionResult] = []
    total_recorded = 0
    all_newly: list[str] = []

    if fetch_limit is None:
        all_uids = client.get_inbox_uid_list()
        total = len(all_uids)
        batch_count = max(1, (total + chunk - 1) // chunk) if total else 0
        log.info(
            "收件箱 IMAP 可见共 %d 封，将分 %d 批全部扫描（每批最多 %d 封）",
            total,
            batch_count,
            chunk,
        )
        if total == 0:
            return [], 0, []

        for batch_no, start in enumerate(range(0, total, chunk), 1):
            batch_uids = all_uids[start : start + chunk]
            end = start + len(batch_uids)
            log.info("--- 批次 %d/%d: 第 %d-%d 封 / 共 %d 封 ---", batch_no, batch_count, start + 1, end, total)
            log.info("正在拉取本批 %d 封邮件...", len(batch_uids))
            mails = client.fetch_uids(batch_uids)
            log.info("本批拉取 %d 封，开始预过滤与检测", len(mails))
            results, newly = _analyze_account(cfg, acc, mails, detector, learned)
            all_results.extend(results)
            all_newly.extend(newly)
            for r in results:
                log.info(_format_result(r))
            _log_stats(len(mails), results)
            if newly:
                log.info("本批新固化: %s", "；".join(newly))
            if not dry_run:
                spam_results = [r for r in results if r.is_spam]
                if spam_results:
                    recorded = queue.add_from_scan(
                        acc.address,
                        mails,
                        results,
                        trusted_senders=cfg.prefilter.trusted_senders,
                    )
                    total_recorded += recorded
                    if recorded:
                        log.info("本批新记录 %d 封垃圾邮件到待删队列", recorded)
        log.info("账户 %s 全部批次完成，累计处理 %d 封", acc.label, len(all_results))
    else:
        log.info("正在拉取 %d 封邮件...", fetch_limit)
        mails = client.fetch_inbox(limit=fetch_limit)
        log.info("开始预过滤与检测，邮件数=%d", len(mails))
        results, newly = _analyze_account(cfg, acc, mails, detector, learned)
        all_results = results
        all_newly = newly
        for r in results:
            log.info(_format_result(r))
        _log_stats(len(mails), results)
        if newly:
            log.info("新固化白名单: %s", "；".join(newly))
        if not dry_run:
            spam_results = [r for r in results if r.is_spam]
            if spam_results:
                recorded = queue.add_from_scan(
                    acc.address,
                    mails,
                    results,
                    trusted_senders=cfg.prefilter.trusted_senders,
                )
                total_recorded = recorded
                if recorded:
                    log.info("本账户新记录 %d 封垃圾邮件到待删队列", recorded)

    return all_results, total_recorded, all_newly


@cli.command("scan")
@click.option("--limit", "-n", default=None, type=int, help="每个账户扫描最新 N 封，默认用配置 batch_size")
@click.option("--all", "scan_all", is_flag=True, help="扫描收件箱全部邮件")
@click.option("--dry-run", is_flag=True, help="仅检测不记录垃圾邮件")
@click.option("--output", "-o", type=click.Path(path_type=Path), help="将检测结果保存为 JSON")
@_account_option
@click.pass_context
def scan(
    ctx: click.Context,
    limit: int | None,
    scan_all: bool,
    dry_run: bool,
    output: Path | None,
    accounts: tuple[str, ...],
) -> None:
    """拉取收件箱邮件检测垃圾邮件，命中后记录到待删队列（不立即删除）"""
    cfg = _load_cfg(ctx)
    target_accounts = resolve_accounts(cfg, accounts or None)
    fetch_limit = _resolve_fetch_limit(limit, scan_all, cfg.detection.batch_size)
    log.info(
        "开始扫描 dry_run=%s fetch=%s accounts=%s",
        dry_run,
        "全部" if fetch_limit is None else fetch_limit,
        [a.address for a in target_accounts],
    )

    detector = SpamDetector(cfg.openai, cfg.detection)
    learned = _learned_store(cfg)
    queue = _spam_queue(cfg)

    purged = queue.purge_trusted_senders(cfg.prefilter.trusted_senders)
    if purged:
        log.info("已从待删队列移除 %d 封白名单发件人邮件", len(purged))

    all_results: list[tuple[EmailConfig, list[DetectionResult]]] = []
    total_recorded = 0

    for acc in target_accounts:
        log.info("=== 账户: %s (%s) ===", acc.label, acc.address)
        with _imap_client(cfg, acc) as client:
            results, recorded, newly = _scan_account_mails(
                cfg, acc, client, fetch_limit, detector, learned, dry_run, queue
            )
            all_results.append((acc, results))
            total_recorded += recorded
            if newly and fetch_limit is not None:
                log.info("新固化白名单: %s", "；".join(newly))

    total_spam = sum(len([r for r in rs if r.is_spam]) for _, rs in all_results)
    total = sum(len(rs) for _, rs in all_results)
    log.info("全部账户合计: 垃圾邮件 %d/%d", total_spam, total)

    if not dry_run and total_recorded:
        log.info(
            "共新记录 %d 封垃圾邮件，使用 opencmail spam list 查看，opencmail spam delete 确认删除",
            total_recorded,
        )
    elif not dry_run:
        pending = queue.pending_count()
        if pending:
            log.info("待删队列中尚有 %d 封垃圾邮件待确认删除", pending)

    if output:
        data = [
            {
                "account": acc.label,
                "address": acc.address,
                "uid": r.uid,
                "subject": r.subject,
                "sender": r.sender,
                "is_spam": r.is_spam,
                "confidence": r.confidence,
                "reason": r.reason,
                "stage": r.stage,
            }
            for acc, results in all_results
            for r in results
        ]
        output.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")
        log.info("检测结果已保存: %s", output)


@cli.group()
def spam() -> None:
    """待确认垃圾邮件队列"""


@spam.command("list")
@_account_option
@click.pass_context
def spam_list(ctx: click.Context, accounts: tuple[str, ...]) -> None:
    """列出待删除的垃圾邮件"""
    cfg = _load_cfg(ctx)
    queue = _spam_queue(cfg)
    target_addresses: set[str] | None = None
    if accounts:
        target_addresses = {a.address for a in resolve_accounts(cfg, accounts)}

    items = queue.list_items()
    if target_addresses:
        items = [i for i in items if i.account in target_addresses]

    if not items:
        log.info("待删队列为空")
        return

    log.info("待删队列共 %d 封垃圾邮件", len(items))
    log.info("\n%s", _format_spam_list_table(items))


@spam.command("show")
@click.argument("item_id")
@click.pass_context
def spam_show(ctx: click.Context, item_id: str) -> None:
    """查看单封待删垃圾邮件的完整内容"""
    cfg = _load_cfg(ctx)
    queue = _spam_queue(cfg)
    item = queue.get(item_id)
    if not item:
        raise click.UsageError(f"未找到记录 ID={item_id}")

    log.info("ID=%s account=%s uid=%s", item.id, item.account, item.uid)
    log.info("发件人: %s", item.sender)
    log.info("主题: %s", item.subject)
    log.info("日期: %s", item.date)
    log.info("检测阶段: %s | 置信度: %s", item.stage, item.confidence)
    log.info("判定原因: %s", item.reason)
    log.info("检测时间: %s", item.detected_at)
    log.info("--- 正文 ---")
    log.info("%s", item.body or "(无正文)")


@spam.command("purge-trusted")
@click.pass_context
def spam_purge_trusted(ctx: click.Context) -> None:
    """从待删队列移除命中白名单配置的邮件（不删除邮箱中的邮件）"""
    cfg = _load_cfg(ctx)
    queue = _spam_queue(cfg)
    removed = queue.purge_trusted_senders(cfg.prefilter.trusted_senders)
    if not removed:
        log.info("无命中白名单的待删邮件")
        return
    log.info("已移出 %d 封白名单邮件（邮箱中未删除）", len(removed))


@spam.command("delete")
@click.option("--yes", "-y", is_flag=True, help="跳过确认")
@click.option("--id", "item_ids", multiple=True, help="只删除指定 ID，可多次使用")
@_account_option
@click.pass_context
def spam_delete(
    ctx: click.Context,
    yes: bool,
    item_ids: tuple[str, ...],
    accounts: tuple[str, ...],
) -> None:
    """确认并永久删除队列中的垃圾邮件"""
    cfg = _load_cfg(ctx)
    queue = _spam_queue(cfg)

    if item_ids:
        items = [queue.get(i) for i in item_ids]
        items = [i for i in items if i is not None]
        if not items:
            raise click.UsageError("未找到指定的队列记录")
    else:
        items = queue.list_items()
        if accounts:
            addrs = {a.address for a in resolve_accounts(cfg, accounts)}
            items = [i for i in items if i.account in addrs]

    if not items:
        log.info("没有待删除的垃圾邮件")
        return

    for item in items:
        log.info(
            "待删 ID=%s | %s | %s | %s",
            item.id,
            item.account,
            item.sender,
            item.subject[:50],
        )

    if not yes and not click.confirm(f"确认永久删除 {len(items)} 封垃圾邮件？"):
        log.info("用户取消删除")
        return

    by_account: dict[str, list[str]] = {}
    for item in items:
        by_account.setdefault(item.account, []).append(item.uid)

    deleted_ids: list[str] = []
    for account, uids in by_account.items():
        acc = _find_account(cfg, account)
        if not acc:
            log.warning("跳过未知账户 %s 的 %d 封邮件", account, len(uids))
            continue
        with _imap_client(cfg, acc) as client:
            count = client.delete_uids(uids)
            log.info("[%s] 已删除 %d 封邮件", acc.label, count)
        removed = queue.remove_by_uids(account, uids)
        deleted_ids.extend(i.id for i in removed)

    log.info("已从队列移除 %d 条记录", len(deleted_ids))


@spam.command("drop")
@click.argument("item_ids", nargs=-1, required=True)
@click.pass_context
def spam_drop(ctx: click.Context, item_ids: tuple[str, ...]) -> None:
    """从队列移除记录但不删除邮箱中的邮件（误判时使用）"""
    cfg = _load_cfg(ctx)
    queue = _spam_queue(cfg)
    removed = queue.remove(list(item_ids))
    if not removed:
        raise click.UsageError("未找到指定的队列记录")
    for item in removed:
        log.info("已移出队列 ID=%s | %s | %s", item.id, item.sender, item.subject[:50])
    log.info("共移出 %d 条记录（邮箱邮件未删除）", len(removed))


@cli.command("delete")
@click.argument("uids", nargs=-1, required=True)
@click.option("--yes", "-y", is_flag=True, help="跳过确认")
@_account_option
@click.pass_context
def delete(
    ctx: click.Context,
    uids: tuple[str, ...],
    yes: bool,
    accounts: tuple[str, ...],
) -> None:
    """按 UID 批量删除邮件（不可恢复）"""
    cfg = _load_cfg(ctx)
    if not accounts:
        if len(cfg.accounts) > 1:
            raise click.UsageError("多账户配置下删除邮件需指定 --account")
        target_accounts = cfg.accounts
    else:
        target_accounts = resolve_accounts(cfg, accounts)

    if len(target_accounts) != 1:
        raise click.UsageError("删除邮件一次只能指定一个账户")

    acc = target_accounts[0]
    log.info("删除邮件请求 account=%s uids=%s", acc.address, list(uids))
    if not yes and not click.confirm(f"[{acc.label}] 确认永久删除 {len(uids)} 封邮件？"):
        log.info("用户取消删除")
        return

    with _imap_client(cfg, acc) as client:
        count = client.delete_uids(uids)
        log.info("[%s] 已删除 %d 封邮件", acc.label, count)


@cli.command("delete-spam")
@click.option("--limit", "-n", default=None, type=int, help="每个账户扫描最新 N 封，默认用配置 batch_size")
@click.option("--all", "scan_all", is_flag=True, help="扫描收件箱全部邮件")
@click.option("--yes", "-y", is_flag=True, help="跳过确认，直接删除检测到的垃圾邮件")
@_account_option
@click.pass_context
def delete_spam(
    ctx: click.Context,
    limit: int | None,
    scan_all: bool,
    yes: bool,
    accounts: tuple[str, ...],
) -> None:
    """检测并直接删除垃圾邮件（支持多账户）"""
    cfg = _load_cfg(ctx)
    target_accounts = resolve_accounts(cfg, accounts or None)
    fetch_limit = _resolve_fetch_limit(limit, scan_all, cfg.detection.batch_size)
    log.info(
        "开始 delete-spam fetch=%s accounts=%s",
        "全部" if fetch_limit is None else fetch_limit,
        [a.address for a in target_accounts],
    )

    detector = SpamDetector(cfg.openai, cfg.detection)
    learned = _learned_store(cfg)
    queue = _spam_queue(cfg)

    pending: list[tuple[EmailConfig, list[str]]] = []

    for acc in target_accounts:
        log.info("=== 账户: %s (%s) ===", acc.label, acc.address)
        with _imap_client(cfg, acc) as client:
            results, _, _ = _scan_account_mails(
                cfg, acc, client, fetch_limit, detector, learned, dry_run=True, queue=queue
            )
            spam_uids = [r.uid for r in results if r.is_spam]
            if spam_uids:
                pending.append((acc, spam_uids))
            else:
                log.info("未检测到垃圾邮件")

    if not pending:
        return

    total = sum(len(uids) for _, uids in pending)
    if not yes and not click.confirm(f"确认永久删除 {total} 封垃圾邮件？"):
        log.info("用户取消删除")
        return

    for acc, uids in pending:
        with _imap_client(cfg, acc) as client:
            count = client.delete_uids(uids)
            log.info("[%s] 已删除 %d 封垃圾邮件", acc.label, count)


@cli.command("list")
@click.option("--limit", "-n", default=20, type=int, help="每个账户列出邮件数量")
@_account_option
@click.pass_context
def list_mails(ctx: click.Context, limit: int, accounts: tuple[str, ...]) -> None:
    """列出收件箱最新邮件（支持多账户）"""
    cfg = _load_cfg(ctx)
    target_accounts = resolve_accounts(cfg, accounts or None)

    for acc in target_accounts:
        log.info("=== 账户: %s (%s) ===", acc.label, acc.address)
        with _imap_client(cfg, acc) as client:
            mails = client.fetch_inbox(limit=limit)
            for m in mails:
                log.info("UID=%s | %s | %s | %s", m.uid, m.date, m.sender, m.subject)


def main() -> None:
    try:
        cli(obj={})
    except FileNotFoundError as e:
        log = get_logger("cli")
        setup_logging()
        log.error("%s", e)
        sys.exit(1)
    except (ValueError, click.UsageError) as e:
        log = get_logger("cli")
        setup_logging()
        log.error("%s", e)
        sys.exit(1)
    except Exception as e:
        log = get_logger("cli")
        setup_logging()
        log.exception("执行失败: %s", e)
        sys.exit(1)


if __name__ == "__main__":
    main()
