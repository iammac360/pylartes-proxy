@AGENTS.md

## Claude Code Notes

- `AGENTS.md` is the canonical engineering instruction file for this repository and is imported inline above (full token cost applies at session start; do not duplicate rules here).
- Claude Code's documented project skill directory is `.claude/skills/<name>/SKILL.md`. If shared skills are added under `.agents/skills/<name>/`, create per-skill symlinks into `.claude/skills/<name>` or read the `SKILL.md` directly.
- Treat Markdown instructions as guidance only; rely on CI workflows (`.github/workflows/`) and harness permissions for enforceable security controls.
