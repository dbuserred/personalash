# CPNotificationsStuck / CPUsageHeldBack

**Severity:** warning for both.
- **NotificationsStuck:** a customer alert notification (email or webhook, OBS-04) has waited
  over 15 minutes. The target is 60 s.
- **UsageHeldBack:** usage events have been held in the outbox for 30 minutes, because metering is
  impaired (HA-06).

## Notifications

```
deploy/aws/deploy.sh sql primary -c "SELECT n.id, n.tenant_id, n.attempts, n.last_error, n.next_attempt_at, c.kind
  FROM notifications n JOIN notification_channels c ON c.id = n.channel_id
  WHERE n.state = 'pending' ORDER BY n.created_at LIMIT 20"
```

- **One customer's webhook failing:** expected behaviour. It retries with backoff and then gives
  up, recording the attempt. Nothing to fix on the platform side; their channel shows the error.
- **Every email failing:** the SMTP relay (`CP_SMTP_HOST`). Check it is reachable and accepting.
- **Nothing attempted at all:** the controller delivers, so see
  [controller-stalled](controller-stalled.md).

## Usage held back

Usage waits in the outbox only while metering is marked impaired. It is recorded once, when that
ends, and none is lost.

```bash
curl -s localhost:8080/v1/platform/degraded-modes -H "Authorization: Bearer $CP_ADMIN_TOKEN"   # via deploy.sh proxy
```

- **`impaired` lists `metering` because someone set it during an incident:** clear it once the
  metering store is healthy:
  `POST /v1/platform/impairments {"dependency": "metering", "impaired": false}`.
- **Metering isn't impaired but the outbox grows:** the controller isn't draining it. See
  [controller-stalled](controller-stalled.md).

## Verify

`cp_notification_oldest_pending_age_seconds` drops under 60, and `cp_usage_outbox` returns to 0.
