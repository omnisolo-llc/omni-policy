export type DecisionEffect = 'allow' | 'deny';
export interface BaselinePolicyInput {
    id: string;
    source: string;
}
export interface EvaluationLimits {
    max_policy_bytes: number;
    max_policy_count: number;
    max_entities: number;
    max_context_attrs: number;
    max_context_depth: number;
}
export interface PolicyBundleInput {
    baseline_forbids?: readonly BaselinePolicyInput[];
    custom_policies: string;
    schema_src?: string | null;
    limits?: EvaluationLimits;
    fail_closed_on_eval_errors?: boolean;
}
export type CedarAttrValue = boolean | number | string | readonly CedarAttrValue[] | {
    readonly [key: string]: CedarAttrValue;
} | {
    readonly type: 'bool';
    readonly value: boolean;
} | {
    readonly type: 'long';
    readonly value: number;
} | {
    readonly type: 'string';
    readonly value: string;
} | {
    readonly type: 'entity_ref';
    readonly value: {
        readonly entity_type: string;
        readonly id: string;
    };
} | {
    readonly type: 'set';
    readonly value: readonly CedarAttrValue[];
} | {
    readonly type: 'record';
    readonly value: {
        readonly [key: string]: CedarAttrValue;
    };
};
export type ParentRefInput = readonly [string, string] | {
    readonly type: string;
    readonly id: string;
} | {
    readonly entity_type: string;
    readonly id: string;
};
export interface EntityInput {
    type: string;
    id: string;
    parents?: readonly ParentRefInput[];
    attrs?: Readonly<Record<string, CedarAttrValue>>;
}
export type ActionInput = string | {
    readonly type?: string;
    readonly name: string;
};
export interface PolicyRequestInput {
    principal: EntityInput;
    action: ActionInput;
    resource: EntityInput;
    extra_entities?: readonly EntityInput[];
    context?: Readonly<Record<string, CedarAttrValue>>;
}
export interface PolicyDecision {
    effect: DecisionEffect;
    require_approval: boolean;
    approval_reasons: string[];
    matched_forbids: string[];
    matched_permits: string[];
    bundle_hash: string;
    evaluation_us: number;
    errors: string[];
}
export interface ShadowDiff {
    primary: PolicyDecision;
    shadow: PolicyDecision;
    effect_changed: boolean;
    approval_changed: boolean;
    added_forbids: string[];
    removed_forbids: string[];
    added_permits: string[];
    removed_permits: string[];
}
export interface PolicyValidationResult {
    ok: boolean;
    bundle_hash?: string;
    policy_count?: number;
    error?: string;
}
export interface PolicyBatchResult {
    ok: boolean;
    bundle_hash?: string;
    decisions: PolicyDecision[];
    error?: string;
}
export interface PolicyShadowResult {
    ok: boolean;
    diff?: ShadowDiff;
    error?: string;
}
export interface PolicyReloadResult {
    ok: boolean;
    bundle_hash?: string;
    error?: string;
}
