"""
utils/webhooks.py — Değişiklik & Kritik Bulgu Bildirim Motoru (Webhook)
=======================================================================
--diff değişiklik yakaladığında veya kritik uyarı oluştuğunda isteğe bağlı
Discord, Slack ve Telegram bildirimleri gönderir.
"""

from __future__ import annotations

from typing import Any, Optional

from config import (
    WEBHOOK_DISCORD_URL,
    WEBHOOK_SLACK_URL,
    WEBHOOK_TELEGRAM_CHAT_ID,
    WEBHOOK_TELEGRAM_TOKEN,
)
from utils.http_client import ResilientHTTPClient, http_client
from utils.logger import logger


def format_diff_message(diff_dict: dict[str, Any]) -> str:
    counts = diff_dict.get("counts", {})
    lines = [
        f"DIOSINT --diff Değişiklik Raporu ({diff_dict.get('module')})",
        f"Hedef: {diff_dict.get('target')}",
        f"Baz Tarama: {diff_dict.get('baseline_scan_id')} -> Güncel: {diff_dict.get('current_scan_id')}",
        f"+ Eklenen: {counts.get('added', 0)} | - Eksilen: {counts.get('removed', 0)} | ~ Değişen: {counts.get('changed', 0)}",
    ]
    for item in (diff_dict.get("added") or [])[:5]:
        lines.append(f"  [+] {item.get('kind')}:{item.get('type')} -> {item.get('value')}")
    for item in (diff_dict.get("removed") or [])[:5]:
        lines.append(f"  [-] {item.get('kind')}:{item.get('type')} -> {item.get('value')}")
    for item in (diff_dict.get("changed") or [])[:5]:
        lines.append(f"  [~] {item.get('kind')}:{item.get('type')} -> {item.get('key')}")
    return "\n".join(lines)


async def send_discord_webhook(
    webhook_url: str,
    diff_dict: dict[str, Any],
    *,
    client: ResilientHTTPClient = http_client,
) -> dict[str, Any]:
    counts = diff_dict.get("counts", {})
    embed = {
        "title": f"DIOSINT --diff Uyarısı: {diff_dict.get('target')}",
        "description": format_diff_message(diff_dict)[:3900],
        "color": 0xD946EF,
        "fields": [
            {"name": "Eklenen (+)", "value": str(counts.get("added", 0)), "inline": True},
            {"name": "Eksilen (-)", "value": str(counts.get("removed", 0)), "inline": True},
            {"name": "Değişen (~)", "value": str(counts.get("changed", 0)), "inline": True},
        ],
    }
    res = await client.post(webhook_url, json_body={"embeds": [embed]}, module="default", timeout=8.0)
    return {"channel": "discord", "ok": res.ok, "status_code": res.status_code, "error": res.error}


async def send_slack_webhook(
    webhook_url: str,
    diff_dict: dict[str, Any],
    *,
    client: ResilientHTTPClient = http_client,
) -> dict[str, Any]:
    text = format_diff_message(diff_dict)
    payload = {
        "text": text,
        "blocks": [
            {
                "type": "header",
                "text": {"type": "plain_text", "text": f"DIOSINT --diff: {diff_dict.get('target')}"[:150]},
            },
            {"type": "section", "text": {"type": "mrkdwn", "text": f"```{text[:2800]}```"}},
        ],
    }
    res = await client.post(webhook_url, json_body=payload, module="default", timeout=8.0)
    return {"channel": "slack", "ok": res.ok, "status_code": res.status_code, "error": res.error}


async def send_telegram_webhook(
    bot_token: str,
    chat_id: str,
    diff_dict: dict[str, Any],
    *,
    client: ResilientHTTPClient = http_client,
) -> dict[str, Any]:
    url = f"https://api.telegram.org/bot{bot_token}/sendMessage"
    payload = {
        "chat_id": chat_id,
        "text": format_diff_message(diff_dict)[:4000],
    }
    res = await client.post(url, json_body=payload, module="default", timeout=8.0)
    return {"channel": "telegram", "ok": res.ok, "status_code": res.status_code, "error": res.error}


async def notify_diff_changes(
    diff_report: Any,
    *,
    webhook_url: Optional[str] = None,
    client: ResilientHTTPClient = http_client,
) -> list[dict[str, Any]]:
    """
    Yapılandırılmış veya --webhook ile verilen Discord/Slack/Telegram
    kanallarına değişiklik bildirimi gönderir.
    """
    diff_dict = diff_report.to_dict() if hasattr(diff_report, "to_dict") else dict(diff_report)
    if not diff_dict.get("has_changes"):
        return []

    results: list[dict[str, Any]] = []

    if webhook_url:
        if "discord.com/api/webhooks" in webhook_url or "discordapp.com/api/webhooks" in webhook_url:
            results.append(await send_discord_webhook(webhook_url, diff_dict, client=client))
        elif "hooks.slack.com" in webhook_url:
            results.append(await send_slack_webhook(webhook_url, diff_dict, client=client))
        else:
            # Genel JSON webhook endpoint'i
            res = await client.post(webhook_url, json_body=diff_dict, module="default", timeout=8.0)
            results.append({"channel": "generic", "ok": res.ok, "status_code": res.status_code, "error": res.error})

    if WEBHOOK_DISCORD_URL and WEBHOOK_DISCORD_URL != webhook_url:
        results.append(await send_discord_webhook(WEBHOOK_DISCORD_URL, diff_dict, client=client))
    if WEBHOOK_SLACK_URL and WEBHOOK_SLACK_URL != webhook_url:
        results.append(await send_slack_webhook(WEBHOOK_SLACK_URL, diff_dict, client=client))
    if WEBHOOK_TELEGRAM_TOKEN and WEBHOOK_TELEGRAM_CHAT_ID:
        results.append(
            await send_telegram_webhook(WEBHOOK_TELEGRAM_TOKEN, WEBHOOK_TELEGRAM_CHAT_ID, diff_dict, client=client)
        )

    for r in results:
        logger.info("Webhook bildirimi (%s): ok=%s status=%s", r["channel"], r["ok"], r.get("status_code"))
    return results
