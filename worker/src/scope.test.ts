import { describe, expect, it } from "vitest";
import type { ServiceDef } from "@nooops/shared";
import { presetRules } from "./inject.js";
import { isScopeGranted, resolveWinningSecret, type SecretCandidate } from "./scope.js";

const OPENAI: ServiceDef = {
  id: "openai",
  name: "OpenAI",
  base_url: "https://api.openai.com",
  auth_in: "header",
  auth_header: "Authorization",
  auth_prefix: "Bearer ",
};

const STRIPE: ServiceDef = {
  id: "stripe",
  name: "Stripe",
  base_url: "https://api.stripe.com",
  auth_in: "header",
  auth_header: "Authorization",
  auth_prefix: "Bearer ",
  non_inheritable: true,
};

const GITHUB: ServiceDef = {
  id: "github",
  name: "GitHub",
  base_url: "https://api.github.com",
  auth_in: "header",
  auth_header: "Authorization",
  auth_prefix: "Bearer ",
};

const CLOUDFLARE_RW: ServiceDef = {
  id: "cloudflare-rw",
  name: "Cloudflare (Read/Write)",
  base_url: "https://api.cloudflare.com",
  auth_in: "header",
  auth_header: "Authorization",
  auth_prefix: "Bearer ",
  non_inheritable: true,
};

describe("scope: device grants & GitHub-mirrored precedence", () => {
  it("enforces granted scopes cleanly and rejects non-array scope payloads", () => {
    expect(isScopeGranted(["acme/proj-a"], { org: "acme", repo: "proj-a" })).toBe(true);
    expect(isScopeGranted(["acme/proj-a"], { org: "acme", repo: "proj-b" })).toBe(false);
    expect(
      isScopeGranted(["team/api/staging"], { org: "team", repo: "api", env: "production" }),
    ).toBe(false);
    expect(isScopeGranted(["team"], { org: "team", repo: "api", env: "production" })).toBe(
      true,
    );
    expect(isScopeGranted("*" as unknown as string[], { org: "acme", repo: "proj-a" })).toBe(false);
  });

  it("resolves Environment -> Repo -> Org (selected repos only) and blocks non_inheritable org secrets", () => {
    const candidates: SecretCandidate[] = [
      {
        id: "org_openai",
        org_id: "o1",
        repo_id: null,
        env_id: null,
        service: "openai",
        org_visibility: "selected",
        selected_repo_ids_json: JSON.stringify(["r_shared"]),
      },
      {
        id: "repo_openai",
        org_id: "o1",
        repo_id: "r_own",
        env_id: null,
        service: "openai",
        org_visibility: "selected",
        selected_repo_ids_json: "[]",
      },
      {
        id: "env_openai",
        org_id: "o1",
        repo_id: "r_own",
        env_id: "e_prod",
        service: "openai",
        org_visibility: "selected",
        selected_repo_ids_json: "[]",
      },
      {
        id: "org_stripe",
        org_id: "o1",
        repo_id: null,
        env_id: null,
        service: "stripe",
        org_visibility: "all",
        selected_repo_ids_json: "[]",
      },
    ];

    expect(
      resolveWinningSecret(candidates, OPENAI, { orgId: "o1", repoId: "r_own", envId: "e_prod" })
        ?.id,
    ).toBe("env_openai");
    expect(
      resolveWinningSecret(candidates, OPENAI, { orgId: "o1", repoId: "r_own", envId: null })?.id,
    ).toBe("repo_openai");
    expect(
      resolveWinningSecret(candidates, OPENAI, { orgId: "o1", repoId: "r_shared", envId: null })
        ?.id,
    ).toBe("org_openai");
    expect(
      resolveWinningSecret(candidates, OPENAI, { orgId: "o1", repoId: "r_unshared", envId: null }),
    ).toBeNull();
    // Stripe is non_inheritable even if org_visibility is 'all'
    expect(
      resolveWinningSecret(candidates, STRIPE, { orgId: "o1", repoId: "r_shared", envId: null }),
    ).toBeNull();
  });

  it("prefers explicit selected_repo_ids_json over org_visibility='all' and selected_org_ids_json", () => {
    const candidates: SecretCandidate[] = [
      {
        id: "org_all_openai",
        org_id: "o1",
        repo_id: null,
        env_id: null,
        service: "openai",
        org_visibility: "all",
        selected_repo_ids_json: "[]",
        selected_org_ids_json: "[]",
      },
      {
        id: "cross_org_selected_org",
        org_id: "o2",
        repo_id: null,
        env_id: null,
        service: "openai",
        org_visibility: "selected",
        selected_repo_ids_json: "[]",
        selected_org_ids_json: JSON.stringify(["o1"]),
      },
      {
        id: "explicit_repo_allowlist",
        org_id: "o2",
        repo_id: null,
        env_id: null,
        service: "openai",
        org_visibility: "selected",
        selected_repo_ids_json: JSON.stringify(["r_target"]),
        selected_org_ids_json: "[]",
      },
    ];

    expect(
      resolveWinningSecret(candidates, OPENAI, { orgId: "o1", repoId: "r_target", envId: null })?.id,
    ).toBe("explicit_repo_allowlist");
    expect(
      resolveWinningSecret(candidates, OPENAI, { orgId: "o1", repoId: "r_other", envId: null })?.id,
    ).toBe("org_all_openai");
  });

  it("blocks non-inheritable write keys on selected_org_ids_json and sorts ties deterministically by updated_at DESC, id ASC", () => {
    // 1. Stripe & cloudflare-rw & write-enabled github cannot be shared org-wide via selected_org_ids_json
    const nonInheritableOrgShared: SecretCandidate[] = [
      {
        id: "stripe_cross_org",
        org_id: "o2",
        repo_id: null,
        env_id: null,
        service: "stripe",
        org_visibility: "selected",
        selected_repo_ids_json: "[]",
        selected_org_ids_json: JSON.stringify(["o1"]),
      },
      {
        id: "cf_rw_cross_org",
        org_id: "o2",
        repo_id: null,
        env_id: null,
        service: "cloudflare-rw",
        org_visibility: "selected",
        selected_repo_ids_json: "[]",
        selected_org_ids_json: JSON.stringify(["o1"]),
      },
      {
        id: "gh_write_cross_org",
        org_id: "o2",
        repo_id: null,
        env_id: null,
        service: "github",
        endpoints_json: null, // full read/write
        org_visibility: "selected",
        selected_repo_ids_json: "[]",
        selected_org_ids_json: JSON.stringify(["o1"]),
      },
    ];
    expect(resolveWinningSecret(nonInheritableOrgShared, STRIPE, { orgId: "o1", repoId: "r1", envId: null })).toBeNull();
    expect(
      resolveWinningSecret(nonInheritableOrgShared, CLOUDFLARE_RW, { orgId: "o1", repoId: "r1", envId: null }),
    ).toBeNull();
    expect(resolveWinningSecret(nonInheritableOrgShared, GITHUB, { orgId: "o1", repoId: "r1", envId: null })).toBeNull();

    // Read-only github key IS inheritable via selected_org_ids_json, even when a write github key sits alongside it
    const withReadOnlyGh: SecretCandidate[] = [
      ...nonInheritableOrgShared,
      {
        id: "gh_readonly_cross_org",
        org_id: "o2",
        repo_id: null,
        env_id: null,
        service: "github",
        endpoints_json: presetRules("read"),
        org_visibility: "selected",
        selected_repo_ids_json: "[]",
        selected_org_ids_json: JSON.stringify(["o1"]),
      },
    ];
    expect(resolveWinningSecret(withReadOnlyGh, GITHUB, { orgId: "o1", repoId: "r1", envId: null })?.id).toBe(
      "gh_readonly_cross_org",
    );

    // 2. Deterministic tie-breaking: updated_at DESC, then id ASC regardless of candidate order
    const cOlder: SecretCandidate = {
      id: "a_older",
      org_id: "o1",
      repo_id: null,
      env_id: null,
      service: "openai",
      updated_at: 100,
      org_visibility: "selected",
      selected_repo_ids_json: JSON.stringify(["r1"]),
    };
    const cNewerB: SecretCandidate = {
      id: "b_newer",
      org_id: "o1",
      repo_id: null,
      env_id: null,
      service: "openai",
      updated_at: 200,
      org_visibility: "selected",
      selected_repo_ids_json: JSON.stringify(["r1"]),
    };
    const cNewerA: SecretCandidate = {
      id: "a_newer",
      org_id: "o1",
      repo_id: null,
      env_id: null,
      service: "openai",
      updated_at: 200,
      org_visibility: "selected",
      selected_repo_ids_json: JSON.stringify(["r1"]),
    };
    expect(resolveWinningSecret([cOlder, cNewerB, cNewerA], OPENAI, { orgId: "o1", repoId: "r1", envId: null })?.id).toBe(
      "a_newer",
    );
    expect(resolveWinningSecret([cNewerA, cNewerB, cOlder], OPENAI, { orgId: "o1", repoId: "r1", envId: null })?.id).toBe(
      "a_newer",
    );
  });
});
