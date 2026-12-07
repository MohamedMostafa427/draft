---
name: "designer-showreel-video"
description: "Make a motion-graphics showreel/case-study video that sells Ahmed's UI/UX work from real product screenshots (Arabic + English, 9:16/16:9, coded music)."
---

# Designer showreel video (from real screens)

Use when Ahmed asks for a promo / showreel / case-study video of a product he designed (e.g. 7lool, Nabda). Talk to him in Egyptian Arabic.

## 0. Framing (most important)
- The video sells **Ahmed as a UI/UX designer**, not the product. Product is the proof of his work.
- He is a designer only — never present him as a developer.
- Cover **every surface he designed** (e.g. restaurant dashboard, POS/KDS, admin panel, website), not one dashboard.
- Metric beat = his design output, in his own wording. Ask him for the real number; never invent one. (7lool: «382 شاشة وحالة × لغتين = 764 فريم».)
- CTA = hire me: «عايز تعمل شغل؟ كلّمني» / "Let's work together" + behance.net/ahmedmagdii8 (ask before adding LinkedIn/email).
- Length can go past 20 s (~28 s worked well).

## 1. Assets — real UI only
- Screens come from his case-study export folder (Figma PNGs), usually in ~/Downloads/<project>-case-study. Request access to that exact folder, stage files in batches of ~14 (big batches time out), then copy into ./assets/screens.
- Never redraw product UI. Crop and animate the real PNGs (cards, rows, tickets, badges). Small "before" states are allowed only by patching with the screen's own pixels (e.g. hide a badge, then pop the real badge crop).
- Logos: from him; recolor to white via alpha for dark/blue backgrounds.
- Read his design-system artifact README for colors/fonts (7lool: brand #0966FF, violet #5B4BF0, landing bg #0A0F1E, Cairo for Arabic, Inter for Latin/numbers).
- Fonts: GitHub raw is blocked. Get Cairo via `npm pack @fontsource/cairo`, convert the **.woff** (not woff2 — no brotli) to TTF with fontTools. Inter is in /usr/share/fonts/opentype/inter.
- Write assets/INVENTORY.md and tell him what was found before animating.

## 2. Story structure (proven)
1. Hook (0–3 s): 5 words of kinetic type, one word per beat, one word on a brand-blue block. Designer framing works: "One product. One designer. From scratch."
2. Intro (2 s): his name built letter-by-letter, "UI / UX DESIGNER" tracked, logo + "CASE STUDY".
3. One section per surface, numbered tag (01 / 04 …), title + one-line sub, each with a **real action**: nav click → real next screen, sort click → real rows reorder, add-to-order → badge pop, ticket "ready" → ticket flies to the Ready column, website scroll + "English" click → EN page.
4. Metric scene: wall of all screens behind, big count-up (slow start, accelerates, flash on land), then the equation line, then product chips.
5. End card on brand blue: logo, name big, CTA button clicked, URL big; iris-close to the hook's dark bg so it loops.

## 3. Engine (Python + PIL → ffmpeg)
- Draw at output size, 30 or 60 fps, one encoded file per scene piped as rawvideo to ffmpeg (libx264 veryfast crf 17), write to *.part.mp4 then rename; concat with `-c copy`; add audio with `-c:v copy`. Re-render only changed scenes.
- Core helpers: `put(canvas, layer, cx, cy, s, alpha, rot, ax, ay)` with bbox-limited affine transform; carded screens (rounded + soft shadow) and a camera `screen(fx, fy, zoom)` that puts a source point at the layout anchor; `to_canvas()` to place cursors/highlights in screen coords.
- Arabic text: PIL with raqm, `direction='rtl'`. Cairo's Arabic subset has no Latin digits → render numbers/Latin in Inter and compose mixed lines from segments (RTL order for Arabic).
- Per-letter animation: render glyphs on a **shared baseline** box (font metrics + anchor 'ls'), not tight bboxes, or letters wobble.
- One timeline, layouts per aspect: 9:16 title on top (y ≈ 0.17H, below Reels/TikTok UI), screen centered lower; 16:9 title in right column with a dark scrim, screen left.
- Desktop surfaces → mouse cursor; **tablet/phone surfaces (POS, KDS, storefront) → touch indicator**, never an arrow.
- Copy lives in a per-language dict so Arabic and English are the same timeline.

## 4. Sound (synthesized in code, 120 BPM)
- numpy/scipy: kick, clap, hats, bass, pad chords, 16th arps in feature sections, risers, impacts, whooshes.
- Buses (drums / music / sfx) with kick sidechain ducking on music.
- Every UI event gets a sound on its exact timestamp: clicks (mouse), taps (touch), pops, ticks for assembly and count-up, whooshes on transitions, a half-second of silence before the metric drop.

## 5. Review loop
- Before any full render: render key frames per beat and send a labeled contact sheet; get his OK.
- Self-check frames at full size, especially around cuts and at 9:16 readability.
- After render: ffprobe duration/size/fps, tile frames every 0.5 s and look for broken moments.

## 6. Lessons — what NOT to do (he called v3 "ruined")
- No heavy sub-frame motion blur: on UI it turns text into mush.
- No 3D card flips: they look cheap and distorted.
- No extreme zooms (×6–9 zoom-throughs, crops that cut cards at the edge) or 3 hard cuts in 1.5 s.
- Don't repeat one transition (e.g. full blue wipe) between every section and don't leave flat-color dead frames.
- What worked: gentle camera pushes, short dip-to-dark (~0.12 s) between sections, a clean slide between POS→KDS, varied title entrances, no tiny credit pill (name appears big in intro, metric, end).
- When editing code with scripted find/replace, never let a write receive a non-string (a trailing comma wiped the engine once); keep a copy before bulk edits.

## 7. Deliverables
- Name files clearly, e.g. `<product>-designer-reel-<lang>-<9x16|1x1|16x9>.mp4`; deliver only the languages/ratios he asks for.
- Offer re-renders of a single scene by timestamp instead of full re-renders.