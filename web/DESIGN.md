# How the console is built

The console is for people who approve payments, database changes and merges. They
are not the people who run the gateway. Whoever changes a page keeps to this.

**Look**

- Use what exists: the classes `card`, `card-head`, `card-title`, `page-title`,
  `btn-primary`, `btn-quiet`, `btn-approve`, `btn-danger`, `btn-link`, `label`,
  `input` and `table-head` (`src/index.css`) and the components `PageHead`, `Note`,
  `Section`, `Values`, `StatusBadge` and `CopyHash` (`src/components/ui.tsx`).
- Body text is `text-sm`, headings start at `text-base`, `text-xs` (13 px) is only for
  side remarks. There is nothing smaller. Sizes are rem and grow on wide screens.
- One accent, `accent-*`, for what one can press. Green, amber, red, purple and
  orange only say how an action stands, always together with a word.
- `font-mono` only for what one copies or compares: IDs, hashes, code.

**Words**

- No code of the server appears as it is: states, decisions, tools, routes, reasons
  and field names go through `useWords()` (`src/i18n/words.ts`). The code itself
  belongs in a tooltip or under "Technical details". Codes of a bundle that are
  not known fall back to themselves.
- Say what happens and what to do, in short sentences, in all four languages. No
  "four eyes", "403", "exit code", "HMAC" or "fail closed".
- The pages are called Approvals, Rules, Records and Try it out
  (审批, 规则, 记录, 场景演练).

**Pages**

- A page that asks for a decision shows, from the top: what is asked for and by
  whom, why it needs a person, the decision, the verified data, and only then
  what the AI says. Everything technical is closed at first.
- It works with 375 px and with the keyboard alone.
