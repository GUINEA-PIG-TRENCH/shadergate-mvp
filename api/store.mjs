import fs from 'node:fs';
import path from 'node:path';

/**
 * Minimal zero-dependency entitlement and webhook idempotency store.
 * Persists atomically to JSON when `statePath` is provided; otherwise in-memory.
 */
export function createEntitlementStore({ statePath = null } = {}) {
  let state = {
    processedEvents: {},
    entitlements: {},
    revokedCustomers: {},
  };

  if (statePath && fs.existsSync(statePath)) {
    try {
      const parsed = JSON.parse(fs.readFileSync(statePath, 'utf8'));
      state = {
        processedEvents: parsed.processedEvents ?? {},
        entitlements: parsed.entitlements ?? {},
        revokedCustomers: parsed.revokedCustomers ?? {},
      };
    } catch {
      // Fail-closed: corrupt state must not silently grant entitlements
      throw new Error(`CORRUPT_ENTITLEMENT_STORE: ${statePath}`);
    }
  }

  function persist() {
    if (!statePath) return;
    fs.mkdirSync(path.dirname(statePath), { recursive: true });
    const tmp = `${statePath}.tmp`;
    fs.writeFileSync(tmp, JSON.stringify(state, null, 2) + '\n', 'utf8');
    fs.renameSync(tmp, statePath);
  }

  return {
    hasProcessedEvent(eventId) {
      return Boolean(eventId && Object.prototype.hasOwnProperty.call(state.processedEvents, eventId));
    },
    markEventProcessed(eventId, eventType = 'unknown') {
      if (!eventId) return;
      state.processedEvents[eventId] = {
        type: eventType,
        processed_at: new Date().toISOString(),
      };
      persist();
    },
    activateEntitlement(customerId, record) {
      if (!customerId) return;
      delete state.revokedCustomers[customerId];
      state.entitlements[customerId] = {
        ...record,
        active: true,
        updated_at: new Date().toISOString(),
      };
      persist();
    },
    revokeEntitlement(customerId, reason = 'subscription_deleted') {
      if (!customerId) return;
      state.revokedCustomers[customerId] = {
        reason,
        revoked_at: new Date().toISOString(),
      };
      if (state.entitlements[customerId]) {
        state.entitlements[customerId].active = false;
      }
      persist();
    },
    isRevoked(customerId) {
      return Boolean(customerId && Object.prototype.hasOwnProperty.call(state.revokedCustomers, customerId));
    },
  };
}
