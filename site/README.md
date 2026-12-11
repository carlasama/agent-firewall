# Site

The project's website: a landing page, the docs (Astro + Starlight), the red
team results and a Cedar policy playground. Visual identity: "Posto de
Controle", see [`design/MOODBOARD.md`](design/MOODBOARD.md) and
[`src/styles/tokens.css`](src/styles/tokens.css).

```sh
npm ci
npm test          # unit tests (vitest)
npm run build     # astro check, static build into dist/, internal link check
npm run preview   # serve dist/ on http://localhost:4321
```

Node 24. `.github/workflows/site.yml` tests, builds and publishes it to
GitHub Pages on every push to `main` that touches the site or what it reads.
Optional build variables:

| Variable | Default | Used for |
|---|---|---|
| `SITE_URL` | unset | canonical URLs and the sitemap (skipped when unset) |
| `BASE_PATH` | unset | serving under a sub-path, e.g. `/agent-firewall` on GitHub Pages |
| `PUBLIC_REPO_URL` | `https://github.com/carlasama/agent-firewall` | links to source files |

## What is read from the repository

Nothing on the site is typed in twice. At build time it reads:

- `policies/examples/*.cedar` for the policies page and the playground;
- `docs/adr/*.md` for the list of decisions;
- `redteam/results/latest.json` for the red team page and the landing page numbers;
- `internal/policy/testdata/example_cases.json`, the 37 policy cases, as presets in the playground.

Rerun the red team suite and rebuild, and the site follows.

## Playground

The playground decides calls in the browser with Cedar compiled to
WebAssembly (`@cedar-policy/cedar-wasm`), while the firewall uses `cedar-go`.
`src/lib/cedar.ts` builds the same request as `internal/policy/engine.go` and
applies the same two rules on top of Cedar. `src/lib/cedar.test.ts` runs the
shared 37 cases, which `internal/policy/examples_test.go` also runs, so the
two engines cannot drift apart on the example policies without a test failing.
See [ADR 0013](../docs/adr/0013-playground-cedar-wasm.md).

The WebAssembly module is about 4.4 MB and loads only on the playground page.

## Layout

```
design/            moodboard and the static hero approved before the build
public/            favicon
scripts/           check-links.mjs (run by npm run build)
src/
  components/      tickets, stamps, verdict badges, docs helpers
  content/docs/    the docs pages (Markdown/MDX)
  layouts/         the landing page layout
  lib/             cedar.ts, redteam.ts, repo.ts, each with tests
  pages/           landing, red team, playground
  styles/          tokens, fonts, Starlight overrides
```

`npm audit` reports a moderate advisory in `css-what`, pulled in by
Starlight's build-time HTML processing. It does not reach the browser; the
only fix offered is a breaking downgrade, so it is left until Starlight
updates.
