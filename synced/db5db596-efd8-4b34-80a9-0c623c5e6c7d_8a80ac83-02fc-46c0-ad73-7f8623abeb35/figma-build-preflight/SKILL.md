---
name: "figma-build-preflight"
description: "Pre-flight checklist and review discipline for directing Claude Code to build Figma screens/components from a design system. Use before writing any build prompt and when reviewing Code's output: verify a component is real (not a static specimen) before reusing it, lock the spec first, never detach, review live in Figma."
---

# Figma build pre-flight (directing Claude Code)

You are the design "brain": you decide the design, write English prompts for Claude Code to execute in Figma, and review the result yourself in the live Figma file. This skill is the checklist that stops the mistakes that have cost whole sessions.

## The core trap: specimen ≠ component
A design-system item can LOOK finished in a screenshot but be a static **specimen** — raw frames, fixed content, no slots/variants/variable content — not a reusable **component**. You only discover this when you try to assemble a screen from it. This has bitten twice (sidebar nav rows; the Table), each costing a rebuild.

**Rule:** Before any prompt says "reuse component X", open X's MASTER in Figma and verify it is a real component with the flexibility the screen needs:
- Are its rows/cells component instances, or raw frames?
- Does it expose the slots / props / variants / variable content (e.g. variable column count, a cell that holds text+tag, an actions slot) the screen requires?
- An instance's screenshot or Code's word is NOT proof — check the master's structure (get_metadata) yourself.
If it is a specimen, the real task is **build the component first**, then the screen.

## Before writing a build prompt
1. **Lock the spec first.** Don't write the prompt until the IA / columns / structure are decided with the user. The spec IS the prompt; a moving spec wastes the prompt.
2. **Verify every "reuse" target** is real and flexible (see specimen≠component).
3. **Name the missing-primitive decision upfront.** If a needed component is missing or rigid, that's a build-the-component task BEFORE the screen — say so; don't let it surface mid-build.
4. **Make each prompt self-contained.** A fresh Claude Code session is cold — never reference "the previous prompt"; paste the full brief, node IDs included.
5. **Put the no-detach guardrail in every build prompt:** if a component can't adapt via instance overrides, Code STOPS and reports — never detach. Detaching multiplies debt across every instance.

## Decision discipline
- Offer the user options only on genuine forks, then **commit**. Don't re-open a locked shared decision.
- Judge shared elements (nav, table) **in a real screen context**, not zoomed in isolation — isolation exaggerates flaws and drives oscillation. Change a locked shared element at most once more, in context.
- Don't flip your own call without new information.

## Review discipline (reviewing what Code built)
- Review **live in Figma with your own eyes** (server renders + get_metadata), never from Code's report alone. The report is a claim to verify.
- **Verify measurements** (contrast, sizes, ratios) by measuring in the file — never cite numbers from memory or a stale handoff doc. (A contrast brief once had Dark ratios mislabeled as Light; measuring caught it.)
- To review a **hidden state** (expandable children, empty/loading), screenshot the component's own variant or a temporary open instance — screenshotting a hidden node in context returns a blank 1x1.
- Nothing closes without eye-review **and** the user's confirmation.

## Front-load the surprises
"DS done" means components validated as reusable, not "specimens exist." Before each new pattern (list, form, detail), audit whether its components are real vs specimens — so surprises arrive in one batch, not screen-by-screen.

## One screen / one task at a time
One build in flight at a time. Report node IDs + measured proof + context %, not PNGs. Keep AR as the reference and mirror EN horizontally only — vertical/stacking order never reverses between RTL and LTR.