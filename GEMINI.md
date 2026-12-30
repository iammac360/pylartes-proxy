@./AGENTS.md

## Gemini CLI & Antigravity Notes

- `AGENTS.md` is the canonical engineering instruction file for this repository.
- **Gemini CLI:** Expands `@./AGENTS.md` via the Memory Import Processor (verify with `/memory show`) and discovers portable skills under `.agents/skills/<name>/SKILL.md` (and `.gemini/skills/`) with `activate_skill` consent.
- **Google Antigravity:** Loads `AGENTS.md` and `GEMINI.md` hierarchically (24 KB per-file cap, 20,000-token aggregate rules budget) and discovers `.agents/skills/<name>/SKILL.md` via progressive disclosure. Because Antigravity's include syntax is `@[label](path)`, the `@./AGENTS.md` line above does not cause Antigravity to double-inline `AGENTS.md`.
- Do not duplicate `AGENTS.md` rules in this file.
