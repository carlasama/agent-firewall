// Where the source lives. Override with PUBLIC_REPO_URL at build time.
export const REPO_URL: string =
  import.meta.env.PUBLIC_REPO_URL ?? "https://github.com/carlasama/agent-firewall";

/** A link to a file or folder in the repository's main branch. */
export function repoFile(path: string): string {
  return `${REPO_URL}/blob/main/${path}`;
}
