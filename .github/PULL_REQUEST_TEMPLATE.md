## Summary

Describe the change and why it is needed.

## Verification

- [ ] `pnpm build` passes
- [ ] `pnpm typecheck` passes
- [ ] `pnpm test` passes
- [ ] Positive and negative tests added for any new or changed diagnostic (`VRD-*`)
- [ ] No `node:*` imports introduced in browser-pure modules (`packages/compiler/src/*`, `packages/runtime/src/{index,postgres,auth}.ts`)
- [ ] No existing `policy`, `pred`, `invariant`, or `*.lock.json` files weakened
- [ ] `skills/verdict/SKILL.md` and `.agents/skills/verdict/SKILL.md` remain in sync (if updated)
