# PromptShield MV3: Token Counter & Splitter

A local-first Chrome Manifest V3 popup that combines exact `o200k_base` token counting, wrapper-aware prompt splitting, and the eleven explainable regex indicators from the PromptShield Python runner.

## Local development

Requirements: Node.js `>=22.13 <23` and npm `>=10`.

```bash
cd extension
npm ci
npm test
npm run typecheck
npm run build
```

The install is used only to build/test locally. For Chrome, open `chrome://extensions`, enable **Developer mode**, choose **Load unpacked**, and select `extension/dist/`. The output includes a generated `manifest.json` and all popup assets.

## Features

- Live input token count using the `o200k_base` encoding from `js-tiktoken`.
- Editable context-window meter; the preset is an editable value, not a provider guarantee.
- Paragraph, sentence-heuristic, Markdown ATX heading, and literal custom-delimiter splitting.
- Each part is measured after adding its complete handoff wrapper. Oversized structural units fall back to Unicode-safe slices selected using real tokenizer counts. Source text is preserved exactly; separators are retained on the preceding unit.
- Individual part copy and copy-all actions.
- PromptShield scan results retain rule ID, category, static severity, description, and a short evidence excerpt.
- Light/dark theme control; prompt text remains in memory only and is not persisted.

## Privacy and permission boundary

Tokenization and scanning execute in the popup's local JavaScript. There are no content scripts, background worker, host permissions, network requests, analytics, sign-in, or model calls. The only extension permission is `clipboardWrite`, used only after a user clicks a copy button. The prompt text is not stored after the popup closes.

The `o200k_base` rank data is bundled as a lazily loaded same-extension build chunk. It is not downloaded at runtime. Bundle size can be comparatively large because the tokenizer vocabulary is shipped with the extension; check `dist/assets/` after building.

## Split modes and limits

- **Paragraphs:** split on blank-line boundaries; CRLF is supported, and boundary whitespace stays with the preceding part.
- **Sentences:** heuristic punctuation/whitespace boundaries, with common abbreviation and initial exceptions. This is not a multilingual NLP sentence parser.
- **Markdown:** recognizes ATX headings (`#` through `######`) at line starts; Setext headings and fenced-code semantics are not parsed.
- **Custom:** literal, case-sensitive delimiter; the separator stays with the preceding part. `\\n`, `\\r`, and `\\t` decode to whitespace and matching is not regular-expression based.
- Oversized units are sliced at Unicode code-point boundaries while testing actual `o200k_base` counts. Every final full wrapper is recounted against the ceiling. Very small limits may not fit the wrapper and will return an error.

Non-final wrappers request acknowledgement and waiting; the final wrapper omits that wait instruction and adds the final-part instruction. Splitting is a convenience format, not a transport protocol and does not guarantee another system will preserve message context.

## Scanner scope

The browser scanner ports the current eleven Python runner rule IDs and their regex intent. It highlights text patterns associated with instruction override, prompt exfiltration, jailbreaks, unsafe actions, delimiter/context attacks, indirect injection, authority escalation, obfuscation, persistence, and tool-chain escalation. This is **not file malware antivirus**, a production enforcement gateway, or proof an attack succeeded. Regex rules can miss attacks and can flag benign quoted examples; findings should be reviewed.

## Tests

`npm test` exercises the scanner rules and core splitter invariants, including exact source reconstruction, CRLF, separators, abbreviations, custom escaped delimiters, wrapper-inclusive limits, multi-digit part totals, Unicode-safe fallback, and invalid limits. `npm run build` typechecks and creates the installable extension folder.
