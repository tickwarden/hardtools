# Credits / AI involvement

The original source code, tests, build scripts and documentation were **written by an AI model (Claude, Anthropic)** in a chat session on 2026-11-12, at the request of the repository owner.

- Original source files carry an `AI-generated (Claude, Anthropic)` header. The later connection reader and workspace tools were AI-assisted as well.
- The code was compiled and exercised by the automated test suite in `test/` (see `SECURITY.md` for what is and is not covered), but it has **not had an independent human security review**. Do that before trusting it with anything that matters.
- The one-file connection card uses Web Crypto. Its offline importer also bundles `age-encryption` (legacy packets) and `fflate` (ZIP) at build time; their licenses and bundled transitive library notices are included in `BAGLAN.html`.
- Image search uses the Wikimedia Commons API and, for the Minecraft Fabric project logo, the official [FabricMC site](https://fabricmc.net/). The logo is fetched on request, not redistributed in the package; no reuse license is assumed. Individual works have their own authors and licenses; the source page is returned with each result.
- Third-party dependencies: `@modelcontextprotocol/sdk`, `zod` (runtime); `typescript`, `esbuild`, `@types/node` (build).

## 2026-12-16: `custom` profile, audit rotation, CI, UI redesign

Also **written by an AI model (Claude, Anthropic)**, in a chat session on 2026-12-16 at the request of the repository owner. Branch `feat/custom-profile`; each commit message states the AI involvement.

- **Added:** the `custom` profile (`src/custom-profile.ts`), the policy file store and `--policy` terminal CLI (`src/policy-store.ts`, `src/policy-cli.ts`), the operator-panel policy editor (`src/panel-policy.ts`), audit log rotation with a chain verifier (`src/audit.ts`), `scripts/run-tests.mjs`, `scripts/check-docs.mjs`, `.github/workflows/ci.yml`, the README tool-table fixes, and the redesign of the shared page shell and styles in `src/ui.ts`.
- **Tested by:** the tests added in that branch (`test/custom-profile`, `policy-store`, `policy-cli`, `panel-policy`, `audit-rotation`, `docs-tools`, `ui-design`), including deliberate mutation checks of the security-relevant behaviours, and by looking at the rendered pages in a headless Chromium (light and dark, 390/820/1280 px). It has **not had an independent human security review**.
- **Not done / not verified:** CPU and memory limits for the shell, Windows, a long-running rotation under real load, and the new GitHub Actions workflow itself (it had not run on GitHub when this was written).
- The design (colour tokens, diff view, layout) is the AI's proposal, not a house style the project already had. Colour pairs are checked by `test/ui-design.test.mjs`.


## 2026-12-19: dead-code cleanup, ChatGPT connector callbacks

AI-assisted (an agent session on 2026-12-19, at the request of the repository owner). Branch `feat/chatgpt-connector`; commit messages state the AI involvement.

- **Removed:** unused function `adoptLatestSession`, unused export `assertHtmlUrl`, unused variables, parameters and imports (confirmed with `tsc --noUnusedLocals --noUnusedParameters`). No behaviour change; the test suite passes.
- **Scan fixes:** dead code hidden behind `void x;` (unreachable lines in `local-cli.ts`, unused `fs`/`origin`/`dc` in `search.ts`, `oauth.ts`, `settings.ts`), an always-true filter in `index.ts`, an always-empty `why` variable in `operator-tool.ts`, unused test helpers, and Claude-only wording in user-facing messages.
- **Added:** ChatGPT connector OAuth callbacks (`https://chatgpt.com/connector_platform_oauth_redirect` and `https://chatgpt.com/connector/oauth/{callback_id}`) in `src/oauth.ts`, with a test for accepted and rejected look-alike URIs. The connection instructions now mention ChatGPT as well as Claude.
- **Not verified:** a live ChatGPT connection (developer mode, real OpenAI callback) has not been tested. It has **not had an independent human security review**.
