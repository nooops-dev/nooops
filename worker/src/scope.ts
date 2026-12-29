import { isReadOnly, type OrgVisibility, type ServiceDef } from "@nooops/shared";

export interface TargetScope {
  org: string;
  repo: string;
  env?: string;
}

export interface SecretCandidate {
  id: string;
  org_id: string;
  repo_id: string | null;
  env_id: string | null;
  service: string;
  enc_scheme?: number | null;
  version?: number | null;
  updated_at?: number | null;
  endpoints_json?: string | null;
  org_visibility: OrgVisibility;
  selected_repo_ids_json: string;
  selected_org_ids_json?: string;
}

/**
 * Checks whether a device's granted scope list permits the requested target scope.
 * Supported grant formats:
 *   - "*" (all orgs/repos)
 *   - "<org>" (entire org, all its repos/envs)
 *   - "<org>/<repo>" (a repo and its environments)
 *   - "<org>/<repo>/<env>" (only that specific environment)
 */
export function isScopeGranted(grantedScopes: string[], target: TargetScope): boolean {
  if (!Array.isArray(grantedScopes)) return false;
  for (const grant of grantedScopes) {
    if (typeof grant !== "string") continue;
    if (grant === "*") return true;
    if (grant === target.org) return true;
    const repoKey = `${target.org}/${target.repo}`;
    if (grant === repoKey) return true;
    if (target.env && grant === `${repoKey}/${target.env}`) return true;
  }
  return false;
}

function compareCandidatesDeterministically(a: SecretCandidate, b: SecretCandidate): number {
  const aUpdated = typeof a.updated_at === "number" && Number.isFinite(a.updated_at) ? a.updated_at : 0;
  const bUpdated = typeof b.updated_at === "number" && Number.isFinite(b.updated_at) ? b.updated_at : 0;
  if (bUpdated !== aUpdated) return bUpdated - aUpdated;
  return a.id < b.id ? -1 : a.id > b.id ? 1 : 0;
}

/**
 * Resolves the winning secret from candidates using GitHub-mirrored precedence:
 *   Environment -> Repo -> Org (only if inheritable AND explicitly shared).
 * Candidates at the same precedence tier are ordered deterministically by `updated_at DESC, id ASC`.
 */
export function resolveWinningSecret<T extends SecretCandidate>(
  candidates: T[],
  service: ServiceDef,
  ids: { orgId: string; repoId: string; envId: string | null },
): T | null {
  const forService = candidates
    .filter((c) => c.service === service.id)
    .slice()
    .sort(compareCandidatesDeterministically);
  const inTargetOrg = forService.filter((c) => c.org_id === ids.orgId);

  // 1. Environment level (narrowest)
  if (ids.envId) {
    const envMatch = inTargetOrg.find((c) => c.repo_id === ids.repoId && c.env_id === ids.envId);
    if (envMatch) return envMatch;
  }

  // 2. Repo level
  const repoMatch = inTargetOrg.find((c) => c.repo_id === ids.repoId && !c.env_id);
  if (repoMatch) return repoMatch;

  // 3. Account level. Explicit per-repo allowlist is narrower than org-wide sharing.
  // High privilege keys may be assigned to an explicit repository allowlist,
  // but they are never inherited across an entire org via org_visibility='all' or selected_org_ids_json.
  const accountSecrets = forService.filter((c) => !c.repo_id && !c.env_id);
  for (const candidate of accountSecrets) {
    try {
      const selected: unknown = JSON.parse(candidate.selected_repo_ids_json);
      if (Array.isArray(selected) && selected.includes(ids.repoId)) return candidate;
    } catch {
      continue;
    }
  }

  const isNonInheritable = (candidate: T): boolean => {
    return Boolean(
      service.non_inheritable ||
        ((service.id === "github" || service.id === "cloudflare") && !isReadOnly(candidate.endpoints_json)),
    );
  };

  const orgMatch = inTargetOrg.find(
    (c) => !c.repo_id && !c.env_id && c.org_visibility === "all" && !isNonInheritable(c),
  );
  if (orgMatch) return orgMatch;

  const explicitlySelectedOrg = accountSecrets.find((candidate) => {
    if (isNonInheritable(candidate)) return false;
    try {
      const selected: unknown = JSON.parse(candidate.selected_org_ids_json ?? "[]");
      return Array.isArray(selected) && selected.includes(ids.orgId);
    } catch {
      return false;
    }
  });
  if (explicitlySelectedOrg) return explicitlySelectedOrg;

  return null;
}

export function formatScope(target: TargetScope): string {
  return target.env ? `${target.org}/${target.repo}/${target.env}` : `${target.org}/${target.repo}`;
}
