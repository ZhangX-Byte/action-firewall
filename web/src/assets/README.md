# Pictures and fonts of the console

| Files | What for |
|---|---|
| `art/hero-*.webp` | next to the title of an action, by kind of tool |
| `art/stage.webp`, `art/login.webp` | the playground before the first scenario, the sign-in page |
| the other `art/*.webp` | kinds of actions, states and page heads, always through `components/art.tsx` |
| `fonts/console-sans-*.woff2` | subsets of Noto Sans SC 2.04, weights 400 to 900 |

The pictures were made with an image model on 2026-12-23 and cut and compressed for the
console. They are decoration: no text, no data, `alt=""`. What they mean always stands next
to them in words. Their paper is white, so use them with the class `art`.

The fonts are under the SIL Open Font License, `fonts/OFL.txt`. The subset `ui` has the
characters of `src/i18n` and of the pages; when texts bring new ones they come from `more`,
and characters in neither come from a font of the system.
