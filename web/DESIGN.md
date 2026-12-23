# How the console is built

The console is for people who approve payments, database changes and merges. They
are not the people who run the gateway. Whoever changes a page keeps to this.

**Look**

- Bright and calm: white cards on a plain warm off-white, the colour
  of the pictures. No gradient, no light and no blue behind the cards. One picture per page. The pictures are rendered objects in white, gold and orange
  (`src/assets/art`, how they were made is in `src/assets/README.md`). They come from
  `src/components/art.tsx`: `Art` for one object, `ToolTile` for what an action does,
  `Hero` for the gate beside a decision, `stateArt` for a state. A picture never says
  something that the words beside it do not say.
- Use what exists: the classes `card`, `card-head`, `card-title`, `panel` for a part of a card,
  `btn-primary`, `btn-quiet`, `btn-approve`, `btn-danger`, `btn-link`,
  `label`, `input`, `table-head` and `table-body`, `folds` for closed sections side by side, `pick` and `pick-on` for something to choose, and
  `dock` for a decision that stays in view (`src/index.css`), and the components
  `PageHead`, `Tabs`, `Note`, `Section`, `Values`, `StatusBadge` and `CopyHash`
  (`src/components/ui.tsx`).
- One size for one thing. A card has round corners of `2xl`, everything inside it `xl` or
  `lg`. Text in a card starts at `px-4`, also in tables. Cards stand `gap-3` apart, buttons
  and inputs are 36 px high, rows of a table about 40 px. A page does not set its own.
- Body text is `text-sm` or `text-base`, `text-xs` (13 px) is only for side remarks.
  There is nothing smaller.
- `navy-*` is for the one main button, `accent-*` (orange) for what is chosen or needs
  somebody. On white, orange text starts at `accent-700`. Green, yellow, red, purple
  and blue only say how an action stands, always together with a word and an icon.
- `font-mono` only for what one copies or compares: IDs, hashes, code.
- The fonts are part of the console (`src/fonts.css`), nothing is loaded from elsewhere.
  Characters that they do not have fall back to the fonts of the computer.

**Words**

- No code of the server appears as it is: states, decisions, tools, routes, reasons
  and field names go through `useWords()` (`src/i18n/words.ts`). The code itself
  belongs in a tooltip or under "Technical details". Codes of a bundle that are
  not known fall back to themselves.
- Say what happens and what to do, in short sentences, in all four languages. No
  "four eyes", "403", "exit code", "HMAC" or "fail closed".
- The pages are called Overview, Approvals, Delegations, Rules, Records and Try it
  out (总览, 审批, 代理审批, 规则, 记录, 场景演练).

**Pages**

- A page that asks for a decision shows, from the top: what is asked for and by
  whom, why it needs a person, what the AI wants beside what the systems say, and
  the decision. On a large screen the decision stays in view at the bottom.
  Everything technical is closed at first.
- A page does not introduce itself. The menu says which one it is, so there is no visible
  title and no sentence about what the page is for, and nothing that the top row offers
  already. A text stays only if somebody would decide differently without it: what cannot
  be undone, who is affected, why a button does not work. An empty list says that it is
  empty, no more.
- A button stands on the card that it works on. Only what switches the whole page has a
  row of its own (`PageHead`).
- A page fits on one screen of 1440 × 900: things that are done one at a time are `Tabs`, and a long list has pages
  as long as the screen (`useRows`). What is open beyond that may scroll.
- While something is loading the page says so. It never shows a 0 or "nothing here"
  that it does not know to be true.
- It works with 375 px and with the keyboard alone.
