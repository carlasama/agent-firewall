// Files read from the repository at build time. Nothing here reaches the
// browser except what a page renders.

const policyFiles = import.meta.glob("../../../policies/examples/*.cedar", {
  query: "?raw",
  import: "default",
  eager: true,
}) as Record<string, string>;

const adrFiles = import.meta.glob("../../../docs/adr/*.md", {
  query: "?raw",
  import: "default",
  eager: true,
}) as Record<string, string>;

export interface ExamplePolicy {
  /** File name, e.g. "02-email-internal-only.cedar". */
  file: string;
  /** Repo-relative path. */
  path: string;
  /** The @id annotation. */
  id: string;
  text: string;
}

export function examplePolicies(): ExamplePolicy[] {
  return Object.entries(policyFiles)
    .map(([p, text]) => {
      const file = p.split("/").pop()!;
      const id = /@id\("([^"]+)"\)/.exec(text)?.[1] ?? file;
      return { file, path: `policies/examples/${file}`, id, text };
    })
    .sort((a, b) => a.file.localeCompare(b.file));
}

export interface Adr {
  number: string;
  title: string;
  status: string;
  path: string;
}

export function adrs(): Adr[] {
  return Object.entries(adrFiles)
    .map(([p, text]) => {
      const file = p.split("/").pop()!;
      const head = /^# ADR (\d+): (.+)$/m.exec(text);
      const status = /^- Status: (.+)$/m.exec(text)?.[1] ?? "";
      return {
        number: head?.[1] ?? file.slice(0, 4),
        title: head?.[2] ?? file,
        status,
        path: `docs/adr/${file}`,
      };
    })
    .sort((a, b) => a.number.localeCompare(b.number));
}
