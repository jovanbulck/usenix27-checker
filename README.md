# USENIX Security '27 PDF format compliance checker

Checks a submission PDF against the formatting requirements in the
[USENIX Security '27 Call for Papers](https://www.usenix.org/conference/usenixsecurity27/call-for-papers).
The same code runs for authors and chairs.

- **Browser**: drop your PDF on the page. Runs fully client-side (MuPDF
  WebAssembly in a Web Worker): the PDF never leaves your machine.
- **CLI** (Node 18+, nothing to install):

  ```
  node cli.js paper.pdf            # exit 0 = clean, 1 = warnings only, 2 = errors
  node cli.js *.pdf --json         # batch mode, one JSON line per file
  ```

- Local hosting: any static file server in the repo root, e.g.
  `python3 -m http.server`.

## Checks

| rule            | requirement (CFP)     | measured                                                                           | level                             |
|-----------------|-----------------------|------------------------------------------------------------------------------------|-----------------------------------|
| `page-size`     | U.S. letter           | page box 8.5" × 11" (± 2 pt)                                                       | ❌ error                          |
| `text-block`    | text block ≤ 7" × 9"  | the template's own 7" × 9" block (0.75" side margins, 1" top), the same window for every paper so a displaced block cannot take it along, + 1.5 pt at the left and top edge (a glyph's side bearing) and 3.5 pt at the right and bottom (a protruding hyphen, a descender); a few scattered overflows (wide table, long URL/code line, bleeding graphic) warn, a systematic enlargement or displacement (most pages, or a page mostly outside) errors | ⚠️ warning (❌ error if systematic) |
| `font-size`     | 10 pt body text       | dominant char size on body pages ≥ 9.8 pt                                          | ❌ error (⚠️ < 9.9)               |
| `font-family`   | Times Roman           | dominant font is a Times variant                                                   | ❌ error                          |
| `abstract-size` | 10 pt abstract        | dominant size of the page-1 abstract is 10 pt (± 0.35)                             | ❌ error (⚠️ if larger)           |
| `caption-size`  | 10 pt float captions  | dominant size of the caption lines ("Figure 1: …", "Table 2. …")                    | ❌ error (⚠️ if larger)           |
| `paragraph-size` | 10 pt run-in labels  | dominant size of the bold run-in `\paragraph` labels, beside body-size prose       | ❌ error (⚠️ if larger)           |
| `heading-size`  | template heading sizes | dominant size per numbered level: 12 / 12 / 10 pt for `\section` / `\subsection` / `\subsubsection` | ❌ error (⚠️ if larger)          |
| `leading`       | 12 pt leading         | dominant baseline distance ≥ 11.8 pt, per body page                                | ❌ error (⚠️ < 11.9)              |
| `two-column`    | two-column format     | ≥ 60 % of lines in one half-page, nothing crossing the gutter on page 1 below the title block (no stretched front matter, no two-column float); per body page, pages whose lines mostly cross it warn (a full-page float has no columns either), more than 3 of them errors | ❌ error                          |
| `column-sep`    | two-column format     | gutter between the columns ≥ 23.76 pt − 2 (the template's `\columnsep` is 0.33")                     | ❌ error                          |
| `heading-space` | no whitespace removal | ≥ 2 headings with < 10.5 pt above (template ~13.7 pt)                              | ❌ error                          |
| `title-space`   | no whitespace removal | whitespace below the page-1 title ≥ 20 pt (template ~30 pt)                        | ❌ error (⚠️ < 24)                |
| `front-matter`  | front matter not squeezed | page-1 body (abstract) starts ≥ 2.8" down (template reserves ~3.5"); above that, the fixed title area was reclaimed (an empty author block is fine) | ❌ error                          |
| `anonymity`     | anonymous submission  | author block has an "Anonymous…"-style marker; names, affiliations, e-mail flagged | ❌ error                          |
| `page-limit`    | body ≤ 13 pages       | body ends where the first appendix / References heading begins; must fit 13 pages (a heading at the top of page 14 = exactly 13 pages is fine; appendices don't count) | ❌ error (⚠️ if no such heading) |
| `open-science`  | required appendix     | "Open Science" heading present                                                     | ❌ error                          |
| `ethics`        | encouraged appendix   | an "Ethics…"-style heading present                                                 | ⚠️ warning                        |
| `metadata`      | anonymous submission  | no author name in PDF metadata (a blinded field, e.g. "Anonymous", is fine)        | ❌ error                          |

Lines with < 5 visible characters (page numbers, listing gutters) are stray
marks: excluded from the text block, covered by the graphics check instead.

## Source code organization

```
.
├── checker.js       policy (RULES) checks
├── cli.js           command-line front end
├── index.html       web front end (+ ui.js, style.css, worker.js)
├── vendor/mupdf/    pinned unmodified MuPDF.js WASM build (AGPL)
└── tests/           known-good/-bad PDF and LaTeX papers
```
