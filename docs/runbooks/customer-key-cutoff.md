# CPCustomerKeyCutOff / CPCustomerKeyCutoffSlow — customer-managed keys (CMP-02)

**Severity:**
- **CutOff (info):** a tenant's key service refused its key. Cutoff is working as designed.
- **CutoffSlow (page):** sealing or restoring has run for more than 10 minutes, so the published
  bound (cutoff within 10 minutes of a refusal) is at risk.

**What cutoff does:**
1. Every data path returns `customer_key_unavailable`.
2. Running compute is suspended.
3. Each branch is dumped, encrypted under the tenant's data key, verified and dropped.
4. The data key is purged from memory.

When the key works again, the data is restored.

## CutOff (info): usually nothing to do

Usually the customer revoked access on purpose: a key rotation, an offboarding test, or a
security event on their side. Check which tenant, and why:

```
deploy/aws/deploy.sh sql primary -c "SELECT tenant_id, state, state_reason, refused_at, sealed_at FROM tenant_keys
  WHERE state <> 'active'"
```

- If the reason is `unreachable for 600s`, the key service is down or unreachable from the
  region. That is not the customer's choice. Tell the customer: their Vault, their network
  allowlist, or their token's expiry.
- Don't try to "fix" a revoked key on the platform side. Only the customer can restore access.

## CutoffSlow (page)

1. **The tenant's key history:** `GET /v1/tenants/{id}/keys` as the operator (`history`,
   `state_reason`).
2. **The cutoff or restore operation:**

   ```
   deploy/aws/deploy.sh sql primary -c "SELECT id, type, state, attempts, failure_reason FROM operations
     WHERE type IN ('tenant.key_cutoff','tenant.key_restore') AND state NOT IN ('succeeded','cancelled')"
   ```

3. **Common causes:**
   - **The engine is slow or unreachable:** sealing dumps each branch. See
     [engine-degraded](engine-degraded.md).
   - **The shared storage** for sealed archives is full.
   - **The controller isn't running:** see [controller-stalled](controller-stalled.md).
4. **If sealing is stuck partway, access is still cut.** The data path refuses from the first
   step, so the customer's intent holds. The risk is only that plaintext lingers past the bound.
   Fix the cause; the workflow resumes where it stopped.

## Verify

The key reaches `sealed` (after a refusal) or `active` (after a restore), and
`cp_customer_keys{state=~"sealing|restoring"}` returns to 0.
