# Paste Privacy Card

Paste Privacy Card is a tiny local-first web app for checking text before you
share it with AI tools, issue trackers, support queues, chats, or public posts.
Paste a draft, scan it, review the findings, and copy a safer version with
secrets and personal data replaced.

![Paste Privacy Card demo](docs/demo.png)

## What it does

- Scans pasted text for common secrets, tokens, payment cards, private URLs,
  local file paths, email addresses, IP addresses, and phone numbers.
- Produces a redacted safe draft with readable replacement labels.
- Generates a Markdown privacy checklist that can be attached to handoffs,
  tickets, pull requests, or incident notes.
- Runs entirely in the browser with no backend, account, upload, or API key.
- Keeps the last draft in local storage so accidental refreshes do not lose
  work.

## Why it is useful

People often paste logs, prompts, repro steps, and support notes into public or
semi-public tools. One missed token or private URL can create cleanup work. This
tool is a fast pre-share stop: input text, inspect findings, copy safe text, and
move on.

## Why it may be worth a star

- The value is visible in the first minute: the sample text immediately shows
  risky items and the safer replacement output.
- It is local-first and dependency-free, so teams can fork it, host it on GitHub
  Pages, or save it as a single static utility.
- The core scanner is testable JavaScript, making custom rules easy to add.
- It solves a recurring workflow problem for AI prompts, issue comments,
  support tickets, and debugging notes without requiring a SaaS account.

## Inspiration

This was inspired by a public scan of recent small productivity and privacy
tools, including local prompt-checking and secure-redaction ideas such as
[Vero](https://veroextension.com/) and Product Hunt-style prompt utility
launches. The code, UI, scanner rules, and copy here are original.

## How to run

```bash
npm install
npm run serve
```

Then open:

```text
http://localhost:5181
```

Because the app is static, you can also serve the folder with any static file
server or publish it with GitHub Pages.

## Core usage

1. Paste a prompt, log, ticket, or public issue draft.
2. Click **Scan draft**.
3. Review the risk score and grouped findings.
4. Copy the safe draft or download the Markdown report.
5. Manually review business context, screenshots, names, and anything a regex
   scanner cannot understand.

## Example output

Input:

```text
Contact jane.roe@example.com with token sk-demo1234567890abcdef1234567890abc.
```

Safe draft:

```text
Contact [REDACTED: email address] with token [REDACTED: API key].
```

## Verification

```bash
npm test
npm run verify:browser
```

The browser verification opens the app in headless Chrome at desktop and
`390x844` mobile sizes, runs a real scan, checks the redacted output, confirms
the Markdown checklist, and fails on horizontal overflow.

## Extension ideas

- Add a team-specific rule editor that exports JSON rule packs.
- Add a diff view that highlights replacements inline.
- Add optional allowlists for domains or fake test credentials.
- Add one-click GitHub issue and Slack-safe templates.
