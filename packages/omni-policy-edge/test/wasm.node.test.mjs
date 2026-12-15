import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import path from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';
import {
  EdgePolicyEngine,
  evaluate,
  evaluateBatch,
  evaluateWithShadow,
  initPolicyWasm,
  isAuthorized,
  validatePolicies,
} from '../dist/index.js';

const PKG_DIR = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const REPO_ROOT = path.resolve(PKG_DIR, '..', '..');

const TENANT_SCHEMA = readFileSync(path.join(REPO_ROOT, 'schemas', 'tenant.cedarschema'), 'utf8');

test('validates policies, pins bundle hash, and rejects reserved built-in IDs and invalid schema', async () => {
  await initPolicyWasm();

  const valid = validatePolicies({
    baseline_forbids: [
      {
        id: 'omni_policy_builtin_cross_tenant',
        source:
          'forbid(principal, action, resource) when { principal.tenant_id != resource.tenant_id };',
      },
    ],
    custom_policies: 'permit(principal, action == Action::"read", resource);',
  });
  assert.equal(valid.ok, true);
  assert.equal(valid.policy_count, 2);
  assert.match(valid.bundle_hash || '', /^[0-9a-f]{64}$/);

  // Reserved built-in ID spoofing must fail closed
  const spoofed = validatePolicies({
    custom_policies:
      '@id("omni_policy_builtin_spoof") permit(principal, action == Action::"read", resource);',
  });
  assert.equal(spoofed.ok, false);
  assert.ok(spoofed.error);

  // Non-forbid baseline must fail closed
  const badBaseline = validatePolicies({
    baseline_forbids: [
      {
        id: 'omni_policy_builtin_bad',
        source: 'permit(principal, action, resource);',
      },
    ],
    custom_policies: '',
  });
  assert.equal(badBaseline.ok, false);

  // Strict schema validation against schemas/tenant.cedarschema
  const badSchemaPolicy = validatePolicies({
    custom_policies:
      'permit(principal == Tenant::User::"u1", action == Tenant::Action::"nonexistent_action", resource);',
    schema_src: TENANT_SCHEMA,
  });
  assert.equal(badSchemaPolicy.ok, false);
});

test('isAuthorized and evaluate enforce non-overridable baseline forbids and @require_approval', async () => {
  await initPolicyWasm();

  const bundle = {
    baseline_forbids: [
      {
        id: 'omni_policy_builtin_cross_tenant',
        source:
          'forbid(principal, action, resource) when { principal.tenant_id != resource.tenant_id };',
      },
    ],
    custom_policies: `
      permit(principal, action == Action::"read", resource);
      @require_approval("high-value transfer requires controller sign-off")
      permit(principal, action == Action::"transfer", resource) when { context.amount_cents > 100000 };
    `,
  };

  // Same tenant read -> allow
  const allowed = isAuthorized(bundle, {
    principal: { type: 'User', id: 'alice', attrs: { tenant_id: 'acme' } },
    action: 'read',
    resource: { type: 'Document', id: 'doc-1', attrs: { tenant_id: 'acme' } },
  });
  assert.equal(allowed.effect, 'allow');
  assert.equal(allowed.require_approval, false);
  assert.equal(allowed.errors.length, 0);

  // Cross-tenant read -> denied by built-in forbid (non-overridable!)
  const denied = evaluate(bundle, {
    principal: { type: 'User', id: 'alice', attrs: { tenant_id: 'acme' } },
    action: 'read',
    resource: { type: 'Document', id: 'doc-2', attrs: { tenant_id: 'other' } },
  });
  assert.equal(denied.effect, 'deny');
  assert.ok(denied.matched_forbids.includes('omni_policy_builtin_cross_tenant'));

  // High-value transfer -> allow with require_approval=true
  const approval = evaluate(bundle, {
    principal: { type: 'User', id: 'alice', attrs: { tenant_id: 'acme' } },
    action: 'transfer',
    resource: { type: 'Account', id: 'acct-1', attrs: { tenant_id: 'acme' } },
    context: { amount_cents: 250000 },
  });
  assert.equal(approval.effect, 'allow');
  assert.equal(approval.require_approval, true);
  assert.deepEqual(approval.approval_reasons, ['high-value transfer requires controller sign-off']);
});

test('malformed JSON, float attributes, null values, and DoS limits fail closed to Deny without panics', async () => {
  await initPolicyWasm();

  const badBundle = evaluate('{bad json', '{}');
  assert.equal(badBundle.effect, 'deny');
  assert.ok(badBundle.errors.length > 0);

  const validBundle = { custom_policies: 'permit(principal, action, resource);' };
  const badReq = evaluate(validBundle, '{not valid json');
  assert.equal(badReq.effect, 'deny');
  assert.ok(badReq.errors.length > 0);

  // Non-integer float rejected cleanly
  const floatAttr = evaluate(validBundle, {
    principal: { type: 'User', id: 'u1' },
    action: 'read',
    resource: { type: 'Doc', id: 'd1' },
    context: { ratio: 1.5 },
  });
  assert.equal(floatAttr.effect, 'deny');
  assert.ok(floatAttr.errors[0].includes('64-bit integers'));

  // DoS limit max_context_attrs enforced
  const limitDenied = evaluate(
    {
      custom_policies: 'permit(principal, action, resource);',
      limits: {
        max_policy_bytes: 65536,
        max_policy_count: 64,
        max_entities: 64,
        max_context_attrs: 1,
        max_context_depth: 4,
      },
    },
    {
      principal: { type: 'User', id: 'u1' },
      action: 'read',
      resource: { type: 'Doc', id: 'd1' },
      context: { a: 1, b: 2 },
    },
  );
  assert.equal(limitDenied.effect, 'deny');
  assert.ok(limitDenied.errors.length > 0);

  // EdgePolicyEngine throws a real JS Error with static non-leaking message
  const canary = 'SECRET_POLICY_CANARY_42';
  assert.throws(
    () => new EdgePolicyEngine(`{"secret":"${canary}`),
    (err) => err instanceof Error && !err.message.includes(canary),
  );

  // > 4 MiB oversized input rejected before WASM allocation
  const huge = 'x'.repeat(4 * 1024 * 1024 + 16);
  assert.throws(() => validatePolicies(huge), RangeError);

  // Invalid JS input types rejected cleanly
  assert.throws(() => evaluate(undefined, {}), TypeError);
  assert.throws(() => evaluateBatch(validBundle, { notAnArray: true }), TypeError);
});

test('evaluateBatch, evaluateWithShadow, and stateful EdgePolicyEngine hot-reload work end-to-end', async () => {
  await initPolicyWasm();

  const bundle = {
    baseline_forbids: [
      {
        id: 'omni_policy_builtin_inactive',
        source: 'forbid(principal, action, resource) when { principal.active == false };',
      },
    ],
    custom_policies: 'permit(principal, action == Action::"read", resource);',
  };

  const batch = evaluateBatch(bundle, [
    {
      principal: { type: 'User', id: 'u1', attrs: { active: true } },
      action: 'read',
      resource: { type: 'Doc', id: 'd1' },
    },
    {
      principal: { type: 'User', id: 'u2', attrs: { active: false } },
      action: 'read',
      resource: { type: 'Doc', id: 'd1' },
    },
    {
      principal: { type: 'User', id: 'u3', attrs: { active: true } },
      action: 'delete',
      resource: { type: 'Doc', id: 'd1' },
    },
  ]);
  assert.equal(batch.ok, true);
  assert.equal(batch.decisions.length, 3);
  assert.equal(batch.decisions[0].effect, 'allow');
  assert.equal(batch.decisions[1].effect, 'deny');
  assert.equal(batch.decisions[2].effect, 'deny');

  // Shadow diffing detects permit -> deny divergence
  const shadow = evaluateWithShadow(
    bundle,
    'permit(principal, action == Action::"write", resource);',
    {
      principal: { type: 'User', id: 'u1', attrs: { active: true } },
      action: 'read',
      resource: { type: 'Doc', id: 'd1' },
    },
  );
  assert.equal(shadow.ok, true);
  assert.equal(shadow.diff?.effect_changed, true);
  assert.equal(shadow.diff?.primary.effect, 'allow');
  assert.equal(shadow.diff?.shadow.effect, 'deny');

  // Stateful EdgePolicyEngine + hot reload preserving baseline forbids
  const engine = new EdgePolicyEngine(bundle);
  try {
    const h1 = engine.bundleHash();
    assert.match(h1, /^[0-9a-f]{64}$/);
    assert.equal(
      engine.isAuthorized({
        principal: { type: 'User', id: 'u1', attrs: { active: true } },
        action: 'write',
        resource: { type: 'Doc', id: 'd1' },
      }).effect,
      'deny',
    );

    const reloaded = engine.reloadCustomPolicies(
      'permit(principal, action == Action::"write", resource);',
    );
    assert.equal(reloaded.ok, true);
    assert.notEqual(reloaded.bundle_hash, h1);

    // Active user write now allowed, inactive user still blocked by immutable baseline forbid!
    assert.equal(
      engine.evaluate({
        principal: { type: 'User', id: 'u1', attrs: { active: true } },
        action: 'write',
        resource: { type: 'Doc', id: 'd1' },
      }).effect,
      'allow',
    );
    assert.equal(
      engine.evaluate({
        principal: { type: 'User', id: 'u2', attrs: { active: false } },
        action: 'write',
        resource: { type: 'Doc', id: 'd1' },
      }).effect,
      'deny',
    );
  } finally {
    engine.free();
  }
});
