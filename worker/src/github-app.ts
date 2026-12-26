type Repo = { name: string; owner: { login: string; type: string } };

// User access tokens intersect installation permissions with the user's own access.
export async function installedRepositories(headers: Record<string, string>): Promise<Repo[]> {
  async function pages<T>(path: string, field: string): Promise<T[]> {
    const rows: T[] = [];
    for (let page = 1; ; page++) {
      const response = await fetch(`https://api.github.com/user/installations${path}?per_page=100&page=${page}`,
        { headers, redirect: "error" });
      if (!response.ok) throw new Error("Installation lookup failed");
      const data = await response.json() as Record<string, T[]>;
      const batch = data[field];
      if (!Array.isArray(batch)) throw new Error("Invalid GitHub response");
      rows.push(...batch);
      if (batch.length < 100) return rows;
    }
  }
  const installs = await pages<{ id: number }>("", "installations");
  const repos: Repo[] = [];
  for (const { id } of installs) {
    if (!Number.isSafeInteger(id)) throw new Error("Invalid installation");
    repos.push(...await pages<Repo>(`/${id}/repositories`, "repositories"));
  }
  return repos;
}
