/** Match the Worker's normalized URL for review, but send the original input for validation. */
function normalizedDestination(input: string): string {
  try {
    const url = new URL(input);
    if (url.protocol !== "https:" || url.username || url.password || url.search || url.hash || url.port) return "";
    return url.origin + url.pathname.replace(/\/$/, "");
  } catch {
    return "";
  }
}

export function reviewServiceDestination(input: string, confirmedUrl: string, currentUrl?: string) {
  const base_url = input.trim();
  const destination = normalizedDestination(base_url);
  const changed = destination !== currentUrl;
  const fields = !destination || (changed && confirmedUrl !== destination)
    ? null
    : { base_url, ...(changed ? { confirm_base_url: confirmedUrl } : {}) };
  return { destination, changed, fields };
}
