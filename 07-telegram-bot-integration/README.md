# 7. Telegram Bot & Integration

## Included modules
- siem_telegram_bot.py — command/message routing, authorization, alert browsing, investigation and report requests.
- siem_intent_router.py — deterministic natural-language intent/entity parsing.
- siem_telegram_html.py — Telegram HTML escaping/splitting helpers.
- siem_notify.py — notification transports, retry/delivery journal, and alert-message links.
- siem_pipeline_state.py — durable lifecycle state and reconciliation.
- desktop.ini — Windows folder metadata only.

## Inputs, outputs, and dependencies
The bot accepts authorized Telegram updates and returns alert/investigation summaries and report attachments. It reads TELEGRAM_BOT_TOKEN or a protected token file, TELEGRAM_ALLOWED_USER_IDS, bot-state paths, and notification settings. It depends on alert, AI, report, audit, network, inventory, and artifact modules; several are absent from the supplied files.

## Security, test, and pipeline role
Never commit bot tokens, allow-lists, registrations, or delivery journals. Original screenshots were withheld from this public source candidate. No message was sent and no bot process was started. Source syntax passed; no Telegram API test or attachment delivery was performed. The intended path is authorized request → alert identification → investigation/report lookup → summary and four attachments. Live service and delivery remain unverified.
