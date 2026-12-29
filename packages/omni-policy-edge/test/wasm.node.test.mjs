import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import os from 'node:os';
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

test('r2 security regressions: clean .wasm binary, non-echoing errors, tagged depth cap, batch/numeric bounds', async () => {
  await initPolicyWasm();

  // 1. Committed WASM binary contains zero local workstation paths
  const wasmBytes = readFileSync(path.join(PKG_DIR, 'pkg', 'web', 'omni_policy_wasm_bg.wasm'));
  const wasmText = Buffer.from(wasmBytes).toString('latin1');
  const homeDir = os.homedir();
  const username = os.userInfo().username;
  const forbiddenPrefixes = [
    ['', 'home', ''].join('/'),
    ['', 'Users', ''].join('/'),
    ['', 'mnt', ''].join('/'),
    REPO_ROOT,
    homeDir,
    ...(username && username.length >= 2 ? [`/${username}/`] : []),
  ];
  for (const prefix of forbiddenPrefixes) {
    assert.equal(
      wasmText.includes(prefix),
      false,
      `WASM binary leaked local path prefix`,
    );
  }

  // 2. Non-echoing errors across all exports + no 1000x batch cloning
  const canary = 'CANARY_SECRET_XYZ_9911';
  const badCedarBundle = {
    custom_policies: `permit(principal == User::"${canary}", action,`,
  };
  const validReq = {
    principal: { type: 'User', id: 'u1' },
    action: 'read',
    resource: { type: 'Doc', id: 'd1' },
  };
  assert.equal(JSON.stringify(validatePolicies(badCedarBundle)).includes(canary), false);
  assert.equal(JSON.stringify(evaluate(badCedarBundle, validReq)).includes(canary), false);
  assert.equal(
    JSON.stringify(evaluateWithShadow({ custom_policies: 'permit(principal, action, resource);' }, badCedarBundle.custom_policies, validReq)).includes(canary),
    false,
  );

  const batchErr = evaluateBatch(badCedarBundle, new Array(100).fill(validReq));
  assert.equal(batchErr.ok, false);
  assert.equal(batchErr.decisions.length, 0);
  assert.equal(JSON.stringify(batchErr).includes(canary), false);

  const runtimeEval = evaluate(
    { custom_policies: `permit(principal, action, resource) when { principal.${canary} == "ok" };` },
    {
      principal: { type: 'User', id: `user_${canary}` },
      action: 'read',
      resource: { type: 'Doc', id: 'd1' },
    },
  );
  assert.equal(runtimeEval.effect, 'deny');
  assert.ok(runtimeEval.errors.length > 0);
  assert.equal(JSON.stringify(runtimeEval).includes(canary), false);

  const reloadEngine = new EdgePolicyEngine({ custom_policies: 'permit(principal, action, resource);' });
  try {
    const reloadErr = reloadEngine.reloadCustomPolicies(badCedarBundle.custom_policies);
    assert.equal(reloadErr.ok, false);
    assert.equal(JSON.stringify(reloadErr).includes(canary), false);
  } finally {
    reloadEngine.free();
  }

  // 3. Tagged AttrValue depth bypass blocked even with permissive bundle limits
  let deepTaggedRecord = { type: 'string', value: 'leaf' };
  for (let i = 0; i < 45; i += 1) {
    deepTaggedRecord = { type: 'record', value: { child: deepTaggedRecord } };
  }
  let deepTaggedSet = { type: 'string', value: 'leaf' };
  for (let i = 0; i < 45; i += 1) {
    deepTaggedSet = { type: 'set', value: [deepTaggedSet] };
  }
  const permissiveBundle = {
    custom_policies: 'permit(principal, action, resource);',
    limits: {
      max_policy_bytes: 65536,
      max_policy_count: 64,
      max_entities: 64,
      max_context_attrs: 64,
      max_context_depth: 500,
    },
  };
  for (const deepVal of [deepTaggedRecord, deepTaggedSet]) {
    const res = evaluate(permissiveBundle, { ...validReq, context: { nested: deepVal } });
    assert.equal(res.effect, 'deny');
    assert.ok(res.errors.some((e) => e.includes('max_context_depth')));
  }

  // 4. Null attributes, u64::MAX / >i64::MAX, 1001-item batch, proto keys, and non-string JSON.stringify
  const nullAttr = evaluate(permissiveBundle, { ...validReq, context: { empty: null } });
  assert.equal(nullAttr.effect, 'deny');
  assert.ok(nullAttr.errors.some((e) => e.includes('null')));

  const u64Dec = evaluate(permissiveBundle, '{"principal":{"type":"User","id":"u1"},"action":"read","resource":{"type":"Doc","id":"d1"},"context":{"big":18446744073709551615}}');
  assert.equal(u64Dec.effect, 'deny');
  assert.ok(u64Dec.errors.some((e) => e.includes('64-bit integers')));

  const overBatch = evaluateBatch(permissiveBundle, new Array(1001).fill(validReq));
  assert.equal(overBatch.ok, false);
  assert.equal(overBatch.decisions.length, 0);
  assert.ok(String(overBatch.error || '').includes('1000'));

  const protoDec = evaluate(
    permissiveBundle,
    '{"principal":{"type":"User","id":"u1"},"action":"read","resource":{"type":"Doc","id":"d1"},"context":{"__proto__":{"polluted":true}}}',
  );
  assert.equal(Object.hasOwn(protoDec, '__proto__'), false);

  assert.throws(
    () => evaluate(permissiveBundle, { toJSON: () => undefined }),
    TypeError,
  );

  // 5. Two-key Cedar records with `type`/`value` keys evaluate without tagged-AttrValue collision.
  const twoKeyRecordBundle = {
    custom_policies:
      'permit(principal, action, resource) when { context.meta.type == "set" && context.meta.value == "admin" };',
  };
  const twoKeyDec = evaluate(twoKeyRecordBundle, {
    ...validReq,
    context: { meta: { type: 'set', value: 'admin' } },
  });
  assert.equal(twoKeyDec.effect, 'allow');

  // 6. Clamped EvaluationLimits reject >64 context attrs even when bundle requests 10000.
  const manyAttrs = Object.fromEntries(Array.from({ length: 80 }, (_, i) => [`k${i}`, i]));
  const clampedAttrsDec = evaluate(
    {
      custom_policies: 'permit(principal, action, resource);',
      limits: {
        max_policy_bytes: 10000000,
        max_policy_count: 10000,
        max_entities: 10000,
        max_context_attrs: 10000,
        max_context_depth: 500,
      },
    },
    { ...validReq, context: manyAttrs },
  );
  assert.equal(clampedAttrsDec.effect, 'deny');
  assert.ok(clampedAttrsDec.errors.some((e) => e.includes('max_context_attrs')));
});
