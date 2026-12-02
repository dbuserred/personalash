# CPNotificationsStuck / CPNotificationsFailing / CPUsageHeldBack

**Severity:** warning for all three.
- **NotificationsStuck:** a customer alert notification (email or webhook, OBS-04) has waited
  over 15 minutes. The target is 60 s.
- **NotificationsFailing:** alert emails were given up as failed in the last 15 minutes
  (`cp_notifications_failed_recent{kind="email"}`). Each delivery is retried 8 times with doubling
  backoff, about 32 minutes in all, so an SMTP outage shows first as NotificationsStuck; this one
  means customers have now missed alerts. Webhook and integration failures are the customer's
  endpoint and don't fire it.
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

### Emails given up (CPNotificationsFailing)

```
deploy/aws/deploy.sh sql primary -c "SELECT n.id, n.tenant_id, n.alert_id, n.event, n.attempts, n.last_error, n.updated_at
  FROM notifications n JOIN notification_channels c ON c.id = n.channel_id
  WHERE n.state = 'failed' AND c.kind = 'email' AND n.updated_at > now() - interval '1 hour'
  ORDER BY n.updated_at DESC LIMIT 50"
```

- **`last_error` is a connection or SMTP error for every row:** the relay (`CP_SMTP_HOST`) is down or
  refusing. Fix it first; the alerts themselves are still in each tenant's alert list.
- **Then tell the affected tenants:** the rows above name them and the alerts they missed (each
  alert's deliveries show `failed` in the console and at `GET /v1/alerts/{id}`). A failed delivery
  is not retried by itself.
- **One address failing, the rest delivered:** that tenant's address is being refused; their
  channel shows the error. Nothing to fix on the platform side.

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

`cp_notification_oldest_pending_age_seconds` drops under 60, `cp_notifications_failed_recent{kind="email"}`
is back to 0 (15 minutes after the last failure), and `cp_usage_outbox` returns to 0.
