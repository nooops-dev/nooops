import { useState } from "react";
import { ChevronDown, FolderGit2, Search } from "./icons.js";

interface ScopeAccount {
  id: string;
  slug: string;
  display_name?: string | null;
  is_personal?: boolean | number;
}
interface ScopeRepository {
  id: string;
  org_id: string;
  name: string;
}
interface ScopePreference {
  key: string;
  type: "account" | "repository";
  org_id: string;
  repo_id: string | null;
  label: string;
  included: boolean;
  overridden?: boolean;
}
interface GitHubScopePickerProps {
  accounts: ScopeAccount[];
  repositories: ScopeRepository[];
  scopes: ScopePreference[];
  includeAll: boolean;
  onIncludeAllChange: (included: boolean) => void;
  onChange: (key: string, included: boolean) => void;
}

export function GitHubScopePicker({ accounts, repositories, scopes, includeAll, onIncludeAllChange, onChange }: GitHubScopePickerProps) {
  const [query, setQuery] = useState("");
  const [expanded, setExpanded] = useState<string | null>(null);
  const filter = query.trim().toLowerCase();
  const included = (key: string, fallback: boolean) => scopes.find(scope => scope.key === key)?.included ?? fallback;
  const accountMatches = (account: ScopeAccount) =>
    account.slug.toLowerCase().includes(filter)
    || (account.display_name || "").toLowerCase().includes(filter);
  const visibleAccounts = accounts.filter(account => accountMatches(account)
    || repositories.some(repo => repo.org_id === account.id && repo.name.toLowerCase().includes(filter)));

  return (
    <div className="sync-scope-picker space-y-3">
      <div className="flex flex-col gap-2 sm:flex-row sm:items-center">
        <label className="ui-input flex min-w-0 flex-1 items-center gap-2 px-2.5 text-[#A3ACB6] sm:max-w-sm">
          <Search size={15} aria-hidden="true" className="shrink-0" />
          <input type="search" aria-label="Find a GitHub account or repository" placeholder="Find an account or repository..." value={query} onChange={event => setQuery(event.target.value)} className="min-h-9 w-full min-w-0 border-0 bg-transparent text-xs text-[#DAE3EE]" />
        </label>
        <label className="flex min-h-10 cursor-pointer items-center gap-2.5 rounded-md px-2.5 text-xs text-[#DAE3EE] hover:bg-white/[0.035]">
          <input type="checkbox" checked={includeAll} onChange={event => onIncludeAllChange(event.target.checked)} aria-label="Allow all new GitHub accounts and repositories by default" />
          <span className="font-medium">Allow all by default</span>
          <span className="text-[#A3ACB6]">Includes new orgs and repos</span>
        </label>
      </div>
      <div className="max-h-72 overflow-y-auto overscroll-contain ui-scroll rounded-lg border border-[#29313A] glass-well divide-y divide-white/[0.07]">
        {visibleAccounts.map(account => {
          const owner = (account.display_name || account.slug).toLowerCase();
          const accountKey = `org:${owner}`;
          const accountIncluded = included(accountKey, includeAll);
          const accountRepos = repositories.filter(repo => repo.org_id === account.id);
          const selectedCount = accountRepos.filter(repo => included(`repo:${owner}/${repo.name.toLowerCase()}`, accountIncluded)).length;
          const isIndeterminate = selectedCount > 0 && selectedCount < accountRepos.length;
          const matchingRepos = accountRepos.filter(repo => accountMatches(account) || repo.name.toLowerCase().includes(filter));
          const open = expanded === account.id || Boolean(filter);
          const panelId = `sync-repositories-${account.id}`;
          return (
            <section key={account.id} className="min-w-0">
              <div className="flex items-center gap-1 px-1.5">
                <label className="flex h-9 w-9 shrink-0 cursor-pointer items-center justify-center">
                  <input
                    type="checkbox"
                    checked={accountIncluded}
                    ref={el => {
                      if (el) el.indeterminate = isIndeterminate;
                    }}
                    onChange={event => onChange(accountKey, event.target.checked)}
                    aria-label={`Include ${account.slug} and its repositories`}
                  />
                </label>
                <button type="button" aria-expanded={open} aria-controls={panelId} onClick={() => setExpanded(expanded === account.id ? null : account.id)} className="flex min-h-10 min-w-0 flex-1 items-center gap-2 py-1 text-left">
                  <span className="min-w-0 flex-1 truncate text-xs font-semibold text-[#DAE3EE]" title={account.slug}>{account.slug}</span>
                  <span className="shrink-0 font-mono text-[10px] tabular-nums text-[#A3ACB6]" aria-label={`${selectedCount} of ${accountRepos.length} repositories included`}>{selectedCount}/{accountRepos.length}</span>
                  <ChevronDown size={14} aria-hidden="true" className={`shrink-0 text-[#A3ACB6] transition-transform ${open ? "rotate-180" : ""}`} />
                </button>
              </div>
              {open && <div id={panelId} className="border-t border-white/[0.06] bg-[#060F16]/20 px-2.5 py-2">
                {matchingRepos.length > 0 ? <div className="grid grid-cols-1 gap-x-4 gap-y-0.5 sm:grid-cols-2">
                  {matchingRepos.map(repo => {
                    const key = `repo:${owner}/${repo.name.toLowerCase()}`;
                    const selected = included(key, accountIncluded);
                    return <label key={repo.id} className="flex min-h-8 min-w-0 cursor-pointer items-center gap-2 rounded px-1.5 text-xs text-[#A3ACB6] hover:bg-white/[0.04] hover:text-[#DAE3EE]">
                      <input type="checkbox" checked={selected} onChange={event => onChange(key, event.target.checked)} aria-label={`Include ${account.slug}/${repo.name}`} />
                      <FolderGit2 size={13} className="shrink-0 text-[#A3ACB6]" aria-hidden="true" />
                      <span className="truncate" title={repo.name}>{repo.name}</span>
                    </label>;
                  })}
                </div> : <p className="px-1.5 py-2 text-xs text-[#A3ACB6]">No repositories in this account yet.</p>}
              </div>}
            </section>
          );
        })}
        {visibleAccounts.length === 0 && <p className="p-4 text-xs text-[#A3ACB6]">{filter ? "No matching accounts or repositories." : "Sync GitHub to discover accounts and repositories."}</p>}
      </div>
    </div>
  );
}
