// Format compliance checker for USENIX Security '27 submissions.
//
// Measures the geometry of a submitted PDF against the CFP formatting
// requirements: every threshold is published in RULES below and includes
// a generous tolerance.
//
// The same file runs in the browser (see worker.js) and under Node
// (see cli.js); in both cases the PDF is analyzed locally and never
// uploaded anywhere. PDF parsing is done by MuPDF (vendor/mupdf/, a
// pinned, unmodified copy of Artifex's official WebAssembly build).
//
// All coordinates are in PDF points (72 per inch) with the origin at the
// TOP-LEFT of the page, x growing right and y growing down, as delivered
// by MuPDF. A box is {x0, y0, x1, y1} with (x0, y0) the top-left corner.
import * as mupdf from "./vendor/mupdf/mupdf.js";

import { VERSION } from "./version.js";
export { VERSION };
export const IN = 72.0; // PDF points per inch

// --- the CFP formatting policy -------------------------------------------

export const RULES = Object.freeze({
  pageW: 8.5 * IN,          // U.S. letter
  pageH: 11 * IN,
  pageTol: 2.0,             // +/- tolerance allowed for PDF toolchains

  blockW: 7 * IN,           // the text block where the template puts it:
  blockH: 9 * IN,           // 0.75" side margins, 1" top margin
  blockX0: 0.75 * IN,
  blockY0: 1 * IN,
  bearingTol: 1.5,          // ink past the left/top edge (side bearing, 0.6 pt)
  overhangTol: 3.5,         // ink past the right/bottom edge (hyphen 1.7 pt,
                            // descender 2.2 pt)
  graphicsTol: 0.25 * IN,   // graphics may bleed a bit further

  columnSep: 0.33 * IN,     // the template's gutter between the two columns
  columnSepTol: 2.0,        // (23.76 pt); it measures 23.8 pt on the nose,
                            // so the tolerance is pure measurement slack
  gutterPages: 3,           // body pages laid out without the gutter that
                            // only warn: a full-page float has no columns
                            // either. More than this is an error.

  bodyPages: 13,            // main body before References

  fontPt: 10,               // body text nominal size
  fontRendered: 9.96,       // what LaTeX renders for 10 pt Times
  fontErr: 9.8,             // a 10 pt body measures ~9.96-10.1; the next
  fontWarn: 9.9,            // standard step down (9.5 pt) measures ~9.46,
                            // so only measurement noise lives in [9.8, 9.9)

  leadingPt: 12,            // single-spaced baselines, per page
  leadingErr: 11.8,         // 12 pt leading measures 12.0 on the nose;
  leadingWarn: 11.9,        // savetrees moderate 11.4, \linespread{0.99} 11.9

  abstractPt: 10,           // the template sets the abstract at body size,
  captionPt: 10,            // float captions likewise, and the run-in
  paragraphPt: 10,          // \paragraph labels likewise
  headingPt: [12, 12, 10],  // \section, \subsection, \subsubsection: the
                            // template's \large, \large and \normalsize
  sizeTol: 0.35,            // measurement noise around a nominal size

  headingGap: 10.5,         // min whitespace above a heading; template
                            // >= ~12.6, titlesec abuse ~6-8
  titleGapPt: 30,           // whitespace below the page-1 title; the
  titleGapErr: 20,          // template's \maketitle leaves ~29.8 pt,
  titleGapWarn: 24,         // savetrees ~7
  bodyStartPt: 3.5 * IN,    // the template's front matter (title + author
  bodyStartMin: 2.8 * IN,   // block) reserves the top ~3.5", where the body
                            // (its abstract) begins. Starting above this can
                            // only come from reclaiming that reserved space.

  sections: [               // appendices (see CFP), placed after the main
                            // body and before References; they do NOT count
                            // toward the page limit (checkPageLimit ends the
                            // body at the first of these or References).
                            // [rule id, heading, detection regex, required?]
                            // (missing: required -> error, else warning)
    ["open-science", "Open Science", /open science/i, true],
    ["ethics", "Ethics / Ethical Considerations", /ethic/i, false],
  ],
});

// --- detection heuristics (how we recognize things, not what the CFP says) ---

const MIN_LINE_CHARS = 5;    // shorter lines (page/listing numbers) are stray marks
const HEADING_BUMP = 0.8;    // a heading is bold or this much larger than body text
const CULPRIT_SHARE = 0.25;  // more offending lines than this share of a page
                             // means the whole page overflows, not a few lines
const SYSTEMIC_PAGES = 3;    // an enlarged block overflows on more than this
const SYSTEMIC_FRAC = 0.5;   // many pages AND more than half of them: that is
                             // a systematic block enlargement (error); a few
                             // scattered overflows (a table, a URL) only warn
const MIN_WHOLE = 10;        // a page counts as over-full (error) only if at
                             // least this many lines overflow -- a high share
                             // on a sparse page (a wide table) does not
const BODY_TOL = 0.5;        // sizes within this of the dominant size are body text
const LEAD_MIN = 6;          // baseline gaps in this range sample the leading;
const LEAD_MAX = 20;         // anything else is a paragraph break
const MIN_GAPS = 8;          // don't judge a page's leading on fewer samples
const PROSE_MIN_FRAC = 0.33; // leading is sampled only below a line at least
                             // this fraction of the text-block width (prose,
                             // not narrow table/figure cells)
const APPENDIX_SPAN = 2;     // pages: the end-matter landmarks sit together
                             // (the CFP gives each appendix about a page)
const MIN_SQUEEZED = 2;      // one compressed heading may be a false positive
const COLUMN_SHARE = 0.6;    // lines that must sit in one half of the page
const MIN_COLUMN_LINES = 8;  // don't measure the column edges on fewer lines
const COLUMN_EDGE_TOL = 2.0; // how close a line must sit to a column edge to
                             // count as that column's text (see columnEdges)
const GUTTER_SHARE = 0.5;    // a page with more than this share of its lines
                             // reaching across the gutter is set in one column
const TITLE_MIN = 13, TITLE_MAX = 17; // the \Large title is ~14.3 pt
const MERGE_GAP = 16;        // fragments this close share a visual row (the
                             // template's column gutter is ~21 pt)

const TIMES_RE = /times|nimbus|termes|stix|ptmr|txr/i;
const BOLD_RE = /bold|medi|heavy|black/i; // Nimbus bold = "-Medi"
// the CFP mandates these appendix titles verbatim ("this appendix must have
// exactly this title"), optionally numbered or lettered by \appendix
const EXACT_TITLE_RE =
  /^(\d{1,2}|[A-Z])?[.\s]*(ethical considerations|open science)\s*$/i;
const REFS_RE = /^\s*(\d{1,2}|[A-Za-z])?[.\s]*(references|bibliography)\s*$/i;
const SECTION_RE = new RegExp(
  // a numbered heading is "N[.N] Word" whose word starts with a capital
  // (Title or Sentence case); the uppercase letter after the number keeps out
  // numbered pseudocode/algorithm lines ("8 end", "15 end"), and requiring
  // whitespace after the number keeps out list items ("1. End users ...":
  // the template numbers sections "7 Limitations", "2.1 Overview")
  "^(\\d{1,2}(\\.\\d{1,2})*\\s+[A-Z]|Abstract\\b|Acknowledg|Availability\\b|" +
  "References\\b|Bibliography\\b|Appendix\\b|Ethic|Open Science)");
// the leading number of a heading, whose dots give its depth ("2.1 Overview"
// -> \subsection). Numbering follows SECTION_RE's no-dot-after-the-number
// discipline, which is what keeps list items ("1. End users ...") out.
const HEADING_NUM_RE = /^\d{1,2}(\.\d{1,2})*(?=\s)/;
// a float caption's first line ("Figure 1: ...", "Table 2. ..."); the
// punctuation after the number is what keeps prose ("Table 2 shows") out
const CAPTION_RE = /^(figure|table|listing|algorithm)\s*\d{1,2}\s*[.:]/i;
const ABSTRACT_RE = /^Abstract\b/;
const ANON_RE = /anonym|blind|redact|omitt|under (review|submission)|(paper|submission)\s*(#|no\b|number|id)/i;
// the unfilled USENIX template author block ("Your N. Here", "Your
// Institution", "Second Name", "Second Institution"): an unfilled template,
// not a deanonymization risk, so it must not trip the anonymity check
const PLACEHOLDER_RE = /\byour (n\b|institution)|\bsecond (name|institution)|\bname institution\b/i;
const AFFIL_RE = /universit|institut|college|laborator|department|school|academ|polytech|\.edu\b|\.ac\.|@/i;

// --- author-facing messages and levels -------------------------------------
// Everything an author can see -- each finding's rule id, its error/warning
// level, and its message -- in one reviewable place. `level` and `rule` are
// strings, or functions of the measured values where the outcome depends on
// how bad the measurement is (the thresholds themselves live in RULES).
// The checks below only measure and call report().

const MESSAGES = {
  "page-size": {
    rule: "page-size",
    level: "error",
    text: ({ n, w, h, r }) =>
      `${n} page(s) are ${(w / IN).toFixed(2)}" x ${(h / IN).toFixed(2)}", ` +
      `not U.S. letter (${num(r.pageW / IN)}" x ${num(r.pageH / IN)}")`,
  },

  // a few isolated overflows (a wide table, a long code line or URL, a figure
  // bleeding out) are honest mistakes -> warning; overflow spread across many
  // pages is a systematic block enlargement -> error (systematic is set true).
  "text-block-lines": {
    rule: "text-block",
    level: ({ systematic }) => (systematic ? "error" : "warning"),
    text: ({ page, n, text, out, wide, tall, r }) =>
      `page ${page}: ${n} line(s) near "${text.slice(0, 40)}" fall ` +
      `${out.toFixed(0)} pt outside the ${blockStr(r)} text block ` +
      `(+${num(r.bearingTol)}-${num(r.overhangTol)} pt for ink); ` +
      (!tall ? "an over-wide table, listing, or figure?"
        : !wide ? "text above or below the block: a header/footer, or " +
                  "squeezed-in lines?"
        : "content outside the block"),
  },

  // most of the page's lines are outside the block: that page is over-full
  "text-block-page": {
    rule: "text-block",
    level: "error",
    text: ({ page, w, h, r }) =>
      `page ${page}: text spans ${(w / IN).toFixed(2)}" x ` +
      `${(h / IN).toFixed(2)}", exceeding the ${blockStr(r)} text block ` +
      `(+${num(r.bearingTol)}-${num(r.overhangTol)} pt for ink)`,
  },

  "text-block-graphics": {
    rule: "text-block",
    level: "warning",
    text: ({ page, w, h, r }) =>
      `page ${page}: content including graphics is ${(w / IN).toFixed(2)}" x ` +
      `${(h / IN).toFixed(2)}", exceeds the ${blockStr(r)} text block ` +
      `(+${num(r.graphicsTol / IN)}" tolerance)`,
  },

  "font-size": {
    rule: "font-size",
    level: ({ size, r }) => (size < r.fontErr ? "error" : "warning"),
    text: ({ size, r }) => (size < r.fontErr
      ? `dominant font size is ${num(size)} pt; the template sets body text ` +
        `at ${num(r.fontPt)} pt (measured as ~${num(r.fontRendered)} pt)`
      : `dominant font size is ${num(size)} pt, slightly below the expected ` +
        `~${num(r.fontRendered)} pt; please verify`),
  },

  "font-family": {
    rule: "font-family",
    level: "error",
    text: ({ font }) =>
      `dominant font '${font}' is not a recognized Times variant; the ` +
      "template sets body text in Times Roman",
  },

  // one per size-fixed role (see sizeRoles): text set smaller than the
  // template reclaims space, larger is a deviation but not a squeeze
  "size": {
    rule: ({ rule }) => rule,
    level: ({ got, want }) => (got < want ? "error" : "warning"),
    text: ({ what, got, want, n, pages }) =>
      `${what} on page(s) ${pageList(pages)} are set at ${num(got)} pt, not ` +
      `the ${num(want)} pt the template uses (${n} line(s))`,
  },

  "leading": {
    rule: "leading",
    level: ({ sample, r }) => (sample < r.leadingErr ? "error" : "warning"),
    text: ({ pages, sample, r }) =>
      `line spacing on page(s) ${pageList(pages)} is` +
      `${sample < r.leadingErr ? "" : " slightly"} below the ` +
      `${num(r.leadingPt)} pt the template sets (e.g. ${num(sample)} pt on ` +
      `page ${pages[0]}; \\linespread or savetrees-style hacks?)`,
  },

  "two-column": {
    rule: "two-column",
    level: "error",
    text: () =>
      "the layout does not look two-column; the template sets two columns",
  },

  // same rule id as two-column: the finding is that the layout is not in two
  // columns, seen per page rather than over the document
  "two-column-pages": {
    rule: "two-column",
    level: ({ pages, r }) => (pages.length > r.gutterPages ? "error" : "warning"),
    text: ({ pages, r }) =>
      `page(s) ${pageList(pages)} are not laid out in two columns: their text ` +
      "reaches across the gutter" +
      (pages.length > r.gutterPages
        ? "; the template sets two columns"
        : " -- a full-page float has no columns either, so please verify " +
          `(more than ${r.gutterPages} such page(s) is an error)`),
  },

  // page 1 has a fixed shape: the title block runs the full width, and under
  // it the body is in two columns from its first line to the last
  "two-column-page-1": {
    rule: "two-column",
    level: "error",
    text: ({ what }) =>
      `page 1: ${what} reaches across the gutter below the title block; the ` +
      "body starts in two columns there (a stretched-out abstract, or a " +
      "two-column float, which page 1 has no room for)",
  },

  "column-sep": {
    rule: "column-sep",
    level: "error",
    text: ({ gap, r }) =>
      `the gutter between the columns measures ${num(gap)} pt; the template ` +
      `sets \\columnsep to ${num(r.columnSep)} pt (a narrower gutter widens ` +
      "both columns and fits more text on every line)",
  },

  "heading-space": {
    rule: "heading-space",
    level: "error",
    text: ({ n, pages }) =>
      `${n} section headings on page(s) ${pageList(pages)} have compressed ` +
      "whitespace above them (titlesec/savetrees-style hacks?)",
  },

  "title-space": {
    rule: "title-space",
    level: ({ gap, r }) => (gap < r.titleGapErr ? "error" : "warning"),
    text: ({ gap, r }) =>
      `page 1: only ${gap.toFixed(1)} pt of whitespace below the title; the ` +
      `template leaves ~${num(r.titleGapPt)} pt (space-around-title trimming?)`,
  },

  // no warning band: the reserved title area is a fixed height, so a body
  // starting above it means that space was deliberately reclaimed
  "front-matter": {
    rule: "front-matter",
    level: "error",
    text: ({ top, r }) =>
      `page 1: the body starts only ${(top / IN).toFixed(2)}" from the top; the ` +
      `template's title block reserves ~${num(r.bodyStartPt / IN)}" ` +
      "(front matter squeezed with negative space or savetrees?)",
  },

  "anonymity": {
    rule: "anonymity",
    level: "error",
    text: ({ text, affil }) =>
      `the author block ("${text.slice(0, 40)}") does not look anonymized` +
      (affil ? " and appears to name an affiliation or e-mail address" : "") +
      "; submissions should be anonymized -- use e.g. 'Anonymous Submission'",
  },

  "page-limit-unknown": {
    rule: "page-limit",
    level: "warning",
    text: ({ r }) =>
      "no References or appendix heading found; the " +
      `${r.bodyPages}-page main-body limit could not be verified`,
  },

  "page-limit-exceeded": {
    rule: "page-limit",
    level: "error",
    text: ({ text, page, r }) =>
      `the main body must fit in ${r.bodyPages} pages, but it runs onto ` +
      `page ${page}, where "${text.slice(0, 30)}" (its first end heading) begins`,
  },

  "section-missing": {
    rule: ({ rule }) => rule,
    level: ({ required }) => (required ? "error" : "warning"),
    text: ({ title, required }) =>
      `no '${title}' section heading found; this appendix is ` +
      `${required ? "required" : "strongly encouraged where applicable"} ` +
      "(see CFP)",
  },

  "metadata": {
    rule: "metadata",
    level: "error",
    text: ({ author }) =>
      `PDF metadata contains an author name ('${author}'); submissions should be ` +
      "anonymized",
  },

  "parse": {
    rule: "parse",
    level: "error",
    text: ({ verb, error }) =>
      `could not ${verb} PDF: ${error}; contact the chairs if you believe ` +
      "the file is valid",
  },
};

// Build the finding for MESSAGES[key] from the measured values.
function report(key, params = {}, loc = {}) {
  const spec = MESSAGES[key];
  const resolve = (v) => (typeof v === "function" ? v(params) : v);
  return finding(resolve(spec.level), resolve(spec.rule),
                 spec.text(params), loc);
}

// --- small helpers ------------------------------------------------------------

// Format a number for a message: 7 stays "7", 9.96 stays "9.96".
function num(v) {
  return String(Math.round(v * 1000) / 1000);
}

function blockStr(r) {
  return `${num(r.blockW / IN)}" x ${num(r.blockH / IN)}"`;
}

// Tally occurrences (a Counter): tally(map, key, count) then mode(map).
function tally(map, key, count = 1) {
  map.set(key, (map.get(key) || 0) + count);
}

function mode(map) {
  let best, bestCount = -1;
  for (const [key, count] of map) {
    if (count > bestCount) [best, bestCount] = [key, count];
  }
  return best;
}

function total(map) {
  let sum = 0;
  for (const count of map.values()) sum += count;
  return sum;
}

// Smallest box covering both `b` and `a` (which may be null).
function union(a, b) {
  if (!a) return { x0: b.x0, y0: b.y0, x1: b.x1, y1: b.y1 };
  return { x0: Math.min(a.x0, b.x0), y0: Math.min(a.y0, b.y0),
           x1: Math.max(a.x1, b.x1), y1: Math.max(a.y1, b.y1) };
}

function asList(box) {
  return box ? [box.x0, box.y0, box.x1, box.y1] : null;
}

function pageList(pages) {
  return [...pages].sort((a, b) => a - b).join(", ");
}

// PDF text can decode to unpaired UTF-16 surrogates (a broken ToUnicode map).
// They are not characters, and JSON.stringify passes them through as \uD8xx
// escapes that strict readers (jq) reject -- one such paper would break a
// whole batch -- so drop the strays and keep the valid pairs.
function wellFormed(text) {
  return text.replace(/[\uD800-\uDBFF][\uDC00-\uDFFF]|[\uD800-\uDFFF]/g,
                      (m) => (m.length === 2 ? m : ""));
}

// --- geometry extraction ------------------------------------------------------
// A Line is {page, text, x0, y0, x1, y1, baseline, size, font, chars} where
// size and font are the dominant character size and font name on the line and
// chars counts its non-whitespace characters. A "solid" line has at least
// MIN_LINE_CHARS of them: stray marks (page numbers, listing-gutter digits)
// are not solid and do not define the text block.

function solid(line) {
  return line.chars >= MIN_LINE_CHARS;
}

// Walk one page's structured text. Returns the page's lines, the baseline
// gaps [gap, size above, size below] between consecutive lines of each
// block, and the page's character-size and font-name tallies.
function extractText(page, pageno) {
  const lines = [], gaps = [], sizes = new Map(), fonts = new Map();
  let cur = null, prev = null;

  const finishLine = () => {
    if (!cur || total(cur.sizes) === 0) { cur = null; return; }
    const line = {
      page: pageno, text: wellFormed(cur.text.trim()),
      x0: cur.x0, y0: cur.y0, x1: cur.x1, y1: cur.y1,
      baseline: mode(cur.baselines),
      size: mode(cur.sizes), font: mode(cur.fonts),
      nfonts: cur.fonts.size,  // 1 = uniformly styled row (see isHeading)
      chars: cur.text.replace(/\s/g, "").length,
    };
    for (const [size, count] of cur.sizes) tally(sizes, size, count);
    for (const [font, count] of cur.fonts) tally(fonts, font, count);
    if (prev && line.baseline - prev.baseline >= LEAD_MIN
             && line.baseline - prev.baseline <= LEAD_MAX) {
      // 4th field: width of the line above, so leading can be sampled from
      // prose lines only and not from narrow table/figure cells (bodyGaps)
      gaps.push([Math.round((line.baseline - prev.baseline) * 10) / 10,
                 prev.size, line.size, prev.x1 - prev.x0]);
    }
    lines.push(line);
    prev = line;
    cur = null;
  };

  const stext = page.toStructuredText();
  stext.walk({
    beginTextBlock() { prev = null; },     // gaps are measured within a block
    beginLine() { cur = { text: "", x0: Infinity, y0: Infinity, x1: -Infinity,
                          y1: -Infinity, sizes: new Map(), fonts: new Map(),
                          baselines: new Map() }; },
    onChar(char, origin, font, size, quad) {
      const fontName = cur && char.trim() !== "" ? font.getName() : null;
      font.destroy();
      if (!cur) return;
      cur.text += char;
      if (char.trim() === "") return;      // whitespace has no geometry to keep
      tally(cur.sizes, Math.round(size * 10) / 10);
      tally(cur.fonts, fontName);
      tally(cur.baselines, Math.round(origin[1] * 10) / 10);
      const [ulx, uly, urx, ury, llx, lly, lrx, lry] = quad;
      cur.x0 = Math.min(cur.x0, ulx, llx);
      cur.y0 = Math.min(cur.y0, uly, ury);
      cur.x1 = Math.max(cur.x1, urx, lrx);
      cur.y1 = Math.max(cur.y1, lly, lry);
    },
    endLine: finishLine,
    endTextBlock: finishLine,
  });
  stext.destroy();
  return { lines, gaps, sizes, fonts };
}

// MuPDF splits a visual row into separate lines at large horizontal gaps
// (e.g. a section heading arrives as "1" plus "Introduction"). Rejoin
// fragments in the same font and size that share a baseline and sit within
// MERGE_GAP of each other, so lines read the way authors see them. The
// column gutter stays unmerged, even when narrowed below MERGE_GAP, and so do
// unrelated neighbors like a code listing's tiny gutter numbers next to
// the code itself (different font size).
function mergeRows(lines, width) {
  const sorted = [...lines].sort((a, b) => (a.baseline - b.baseline) || (a.x0 - b.x0));
  const merged = [];
  for (const line of sorted) {
    const last = merged[merged.length - 1];
    const gap = last ? line.x0 - last.x1 : Infinity;
    if (last && Math.abs(line.baseline - last.baseline) < 0.6
             && gap > -2 && gap < MERGE_GAP
             && !(last.x1 < width / 2 && line.x0 > width / 2)  // the gutter
             && Math.abs(line.size - last.size) <= 0.3 && line.font === last.font) {
      last.text += " " + line.text;
      if (line.chars > last.chars) { // the longer fragment sets size and font
        last.size = line.size;
        last.font = line.font;
      }
      last.nfonts = Math.max(last.nfonts, line.nfonts);
      last.chars += line.chars;
      last.x1 = Math.max(last.x1, line.x1);
      last.y0 = Math.min(last.y0, line.y0);
      last.y1 = Math.max(last.y1, line.y1);
    } else {
      merged.push({ ...line });
    }
  }
  return merged;
}

// Collect the bounding box of every drawing and image on the page by
// replaying its content stream into a device that only records geometry.
function extractGraphics(page, width, height) {
  const gfx = [];
  // Active clip rectangles, innermost last. Plot data often extends past
  // its axes and is clipped away in the PDF: without intersecting against
  // the clip, such invisible content inflates a figure's bounds (seen in
  // the wild reaching y=0). Only recorded bounds are clipped; the stack
  // must stay balanced, so unknown clip shapes push a non-narrowing entry.
  const clips = [];
  const clip = () => (clips.length ? clips[clips.length - 1] : null);
  const pushClip = (rect) => {
    const c = clip();
    clips.push(c ? [Math.max(rect[0], c[0]), Math.max(rect[1], c[1]),
                    Math.min(rect[2], c[2]), Math.min(rect[3], c[3])] : rect);
  };
  const record = (rect) => {
    const c = clip() || [0, 0, width, height];
    const box = { x0: Math.max(rect[0], c[0], 0),
                  y0: Math.max(rect[1], c[1], 0),
                  x1: Math.min(rect[2], c[2], width),
                  y1: Math.min(rect[3], c[3], height) };
    if (box.x1 > box.x0 && box.y1 > box.y0) gfx.push(box);
  };
  const plainStroke = new mupdf.StrokeState(
    { lineCap: "Butt", lineJoin: "Miter", lineWidth: 1, miterLimit: 10 });
  const pathRect = (path, stroke, ctm) =>
    mupdf.Rect.transform(path.getBounds(stroke, mupdf.Matrix.identity), ctm);
  const unitRect = (ctm) => {            // the unit square under `ctm`
    const xs = [ctm[4], ctm[0] + ctm[4], ctm[2] + ctm[4], ctm[0] + ctm[2] + ctm[4]];
    const ys = [ctm[5], ctm[1] + ctm[5], ctm[3] + ctm[5], ctm[1] + ctm[3] + ctm[5]];
    return [Math.min(...xs), Math.min(...ys), Math.max(...xs), Math.max(...ys)];
  };
  const drop = (...objs) => { for (const o of objs) o.destroy(); };
  const device = new mupdf.Device({
    fillPath(path, evenOdd, ctm, cs) { record(pathRect(path, plainStroke, ctm)); drop(path, cs); },
    strokePath(path, stroke, ctm, cs) { record(pathRect(path, stroke, ctm)); drop(path, stroke, cs); },
    fillImage(image, ctm) { record(unitRect(ctm)); drop(image); },
    fillImageMask(image, ctm, cs) { record(unitRect(ctm)); drop(image, cs); },
    fillShade(shade, ctm) { record(unitRect(ctm)); },
    clipPath(path, evenOdd, ctm) { pushClip(pathRect(path, plainStroke, ctm)); drop(path); },
    clipStrokePath(path, stroke, ctm) { pushClip(pathRect(path, stroke, ctm)); drop(path, stroke); },
    clipImageMask(image, ctm) { pushClip(unitRect(ctm)); drop(image); },
    clipText(text) { pushClip(clip() || [0, 0, width, height]); drop(text); },
    clipStrokeText(text, stroke) { pushClip(clip() || [0, 0, width, height]); drop(text, stroke); },
    popClip() { clips.pop(); },
  });
  page.run(device, mupdf.Matrix.identity);
  device.close();
  device.destroy();
  plainStroke.destroy();
  return gfx;
}

// The text lines that count on a page (see `solid`).
function solidLines(page) {
  return page.lines.filter(solid);
}

// Union of a page's solid text lines; null if there are none.
function textBBox(page) {
  return solidLines(page).reduce((box, l) => union(box, l), null);
}

// All content on a page, graphics included; null on a blank page.
function contentBBox(page) {
  return page.gfx.reduce((box, g) => union(box, g), textBBox(page));
}

// Analyze an opened MuPDF document into the plain facts the checks need:
//   { pages: [{number, width, height, lines, gaps, gfx}],
//     bodySize, bodyFont, author, window }
// Throws if the file has no extractable text.
export function analyze(doc, rules) {
  const sizes = new Map(), fonts = new Map();
  const pages = [];
  for (let i = 0; i < doc.countPages(); i++) {
    const page = doc.loadPage(i);
    const [x0, y0, x1, y1] = page.getBounds();
    const width = x1 - x0, height = y1 - y0;
    const text = extractText(page, i + 1);
    for (const [size, count] of text.sizes) tally(sizes, size, count);
    for (const [font, count] of text.fonts) tally(fonts, font, count);
    pages.push({ number: i + 1, width, height,
                 lines: mergeRows(text.lines, width), gaps: text.gaps,
                 sizes: text.sizes, fonts: text.fonts,
                 gfx: extractGraphics(page, width, height) });
    page.destroy();
  }
  if (sizes.size === 0) {
    throw new Error("no text found (scanned or image-only file?)");
  }
  // The template's block plus the ink tolerance, the same for every paper: a
  // window fitted to the paper would slide along with a displaced block.
  const span = (lo, length) => ({ lo: lo - rules.bearingTol,
                                  hi: lo + length + rules.overhangTol });
  const window = { x: span(rules.blockX0, rules.blockW),
                   y: span(rules.blockY0, rules.blockH) };
  const result = { pages, bodySize: mode(sizes), bodyFont: mode(fonts),
                   author: wellFormed(doc.getMetaData("info:Author") || ""),
                   window,
                   bodyEnd: null,                  // first refs/appendix heading
                   bodyEndPage: pages.length + 1 };
  // Font and leading rules apply to the MAIN BODY: a long bibliography,
  // appendix listings, or tables may legitimately use denser text and must
  // not skew the dominant size. Locate the end of the body (found with the
  // document-wide guess) and re-derive the dominant size and font from the
  // body pages only.
  result.endMatter = endMatter(result, rules);
  result.bodyEnd = result.endMatter[0] || null;
  if (result.bodyEnd) {
    result.bodyEndPage = result.bodyEnd.page;
    if (result.bodyEndPage > 1) {
      const bodySizes = new Map(), bodyFonts = new Map();
      for (const p of pages.slice(0, result.bodyEndPage - 1)) {
        for (const [size, count] of p.sizes) tally(bodySizes, size, count);
        for (const [font, count] of p.fonts) tally(bodyFonts, font, count);
      }
      if (bodySizes.size) {
        result.bodySize = mode(bodySizes);
        result.bodyFont = mode(bodyFonts);
      }
    }
  }
  return result;
}

// (page, gap) between consecutive body-text baselines, on body pages only.
// Gaps next to footnote- or table-sized text are excluded, and pages after
// the one where the bibliography/appendices start are free (see analyze;
// the marker page itself still holds body text above the heading), so
// legitimately denser text cannot skew the line-spacing measurement.
function bodyGaps(doc) {
  const result = [];
  const proseWidth = PROSE_MIN_FRAC * (doc.window.x.hi - doc.window.x.lo);
  for (const p of doc.pages) {
    if (p.number > doc.bodyEndPage) continue;
    for (const [gap, above, below, wAbove] of p.gaps) {
      if (Math.abs(above - doc.bodySize) <= BODY_TOL
          && Math.abs(below - doc.bodySize) <= BODY_TOL
          && wAbove >= proseWidth) {  // skip narrow table/figure cells
        result.push([p.number, gap]);
      }
    }
  }
  return result;
}

// Never smaller than body text (rules out bold keywords in 8 pt listings).
function isHeading(doc, line) {
  return line.size >= doc.bodySize + HEADING_BUMP
      || (line.size >= doc.bodySize - BODY_TOL && BOLD_RE.test(line.font));
}

// The fragments sitting to the right of `line`, on its own baseline.
function beside(page, line) {
  return page.lines.filter((n) => n !== line && n.x0 >= line.x1 - 2
                                && Math.abs(n.baseline - line.baseline) < 2);
}

// Numbered-heading depth (1 = \section, 2 = \subsection, ...), 0 if the line
// is not a numbered heading.
function headingDepth(doc, line) {
  const number = line.nfonts === 1 && isHeading(doc, line)
                 && SECTION_RE.test(line.text) && HEADING_NUM_RE.exec(line.text);
  return number ? number[0].split(".").length : 0;
}

// Heading lines in reading order: per page, left column then right, top down.
function* headings(doc) {
  for (const p of doc.pages) {
    const column = (l) => (l.x0 > p.width / 2 ? 1 : 0);
    yield* p.lines.filter((l) => isHeading(doc, l))
                  .sort((a, b) => column(a) - column(b) || a.y0 - b.y0);
  }
}

// Where the end matter (the appendices and References) begins: the page
// limit does not count it. A landmark counts at its LAST occurrence, since
// ethics may be discussed in the body, or named in the title, long before
// the appendix; and one standing far ahead of the next is such a mention
// rather than the start of the appendices.
function endMatter(doc, rules) {
  const heads = [...headings(doc)];
  const landmarks = lastLandmarks(doc, heads, rules);
  const start = landmarks.find((l, i) => {
    const next = landmarks[i + 1];
    // References is never a body mention; an appendix landmark is one unless
    // the next landmark follows closely (a bibliography can run for pages)
    return !next || REFS_RE.test(l.text) || next.page - l.page <= APPENDIX_SPAN;
  });
  return start ? heads.slice(heads.indexOf(start)) : [];
}

// The last heading matching each end-matter pattern, in reading order. The
// CFP's verbatim title wins where a paper uses it, then a title-sized
// heading: the template's own appendix boilerplate ("... study the Ethics
// Guidelines ...") is bold body text and matches the loose pattern too.
function lastLandmarks(doc, heads, rules) {
  const patterns = [REFS_RE, ...rules.sections.map(([, , pattern]) => pattern)];
  return patterns
    .map((re) => {
      const hits = heads.filter((l) => re.test(l.text));
      const exact = hits.filter((l) => EXACT_TITLE_RE.test(l.text));
      const titled = hits.filter((l) => l.size >= doc.bodySize + HEADING_BUMP);
      return [exact, titled, hits].find((set) => set.length)?.pop();
    })
    .filter(Boolean)
    .sort((a, b) => heads.indexOf(a) - heads.indexOf(b));
}


// --- the checks: each takes (doc, rules) and returns a list of findings ------
// -----------------------------------------------------------------------------

export function finding(level, rule, message,
                        { page = null, bbox = null, pages = null,
                          boxes = null } = {}) {
  return { level, rule, message, page, bbox,
           pages: pages ? [...pages].sort((a, b) => a - b) : null,
           boxes }; // multi-page highlights: [[page, [x0, y0, x1, y1]], ...]
}

// Pages must be U.S. letter.
function checkPageSize(doc, r) {
  const bad = doc.pages.filter((p) => Math.abs(p.width - r.pageW) > r.pageTol
                                   || Math.abs(p.height - r.pageH) > r.pageTol);
  if (!bad.length) return [];
  return [report("page-size",
    { n: bad.length, w: bad[0].width, h: bad[0].height, r },
    { page: bad[0].number })];
}

// Text must fit the block window placed once per document. A few isolated
// overflows (a wide table, a long code line, a bleeding figure) are honest
// mistakes and warn; overflow on many pages is a systematic block enlargement
// and errors, as does a page whose text is mostly outside the block.
function checkTextBlock(doc, r) {
  const { x, y } = doc.window;
  // classify each page's overflow first, so the level can reflect how
  // widespread it is across the document
  const pages = [];
  for (const p of doc.pages) {
    const pl = solidLines(p);
    const wide = pl.filter((l) => l.x0 < x.lo || l.x1 > x.hi);
    const tall = pl.filter((l) => l.y0 < y.lo || l.y1 > y.hi);
    const culprits = wide.concat(tall.filter((l) => !wide.includes(l)));
    const out = culprits.length ? Math.max(...culprits.flatMap((l) =>
      [x.lo - l.x0, l.x1 - x.hi, y.lo - l.y0, l.y1 - y.hi])) : 0;
    const whole = culprits.length >= MIN_WHOLE
                  && culprits.length > pl.length * CULPRIT_SHARE;
    pages.push({ p, pl, wide, tall, culprits, out, whole });
  }
  // systematic: a page over-full end to end, or text spilling on many pages
  // AND on more than half the document (an enlarged block, not scattered
  // isolated overflows like a wide table or an unbreakable URL here and there)
  const overflowPages = pages.filter((i) => i.culprits.length).length;
  const systematic = pages.some((i) => i.whole)
    || (overflowPages > SYSTEMIC_PAGES
        && overflowPages > SYSTEMIC_FRAC * doc.pages.length);

  const findings = [];
  for (const i of pages) {
    if (i.culprits.length && i.whole) {
      const box = textBBox(i.p);
      findings.push(report("text-block-page",
        { page: i.p.number, w: box.x1 - box.x0, h: box.y1 - box.y0, r },
        { page: i.p.number, bbox: asList(box) }));
    } else if (i.culprits.length) {
      const box = i.culprits.reduce((b, l) => union(b, l), null);
      findings.push(report("text-block-lines",
        { page: i.p.number, n: i.culprits.length, text: i.culprits[0].text,
          out: i.out, wide: i.wide.length, tall: i.tall.length, systematic, r },
        { page: i.p.number, bbox: asList(box) }));
    } else {
      const box = contentBBox(i.p);
      if (!box) continue;
      const w = box.x1 - box.x0, h = box.y1 - box.y0;
      if (w > r.blockW + r.graphicsTol || h > r.blockH + r.graphicsTol) {
        findings.push(report("text-block-graphics",
          { page: i.p.number, w, h, r }, { page: i.p.number, bbox: asList(box) }));
      }
    }
  }
  return findings;
}

// Body text must be 10 pt Times (dominant size and font family).
function checkFont(doc, r) {
  const findings = [];
  if (doc.bodySize < r.fontWarn) {
    findings.push(report("font-size", { size: doc.bodySize, r }));
  }
  if (!TIMES_RE.test(doc.bodyFont)) {
    findings.push(report("font-family", { font: doc.bodyFont }));
  }
  return findings;
}

// A run-in \paragraph label: a bold lead-in with BODY-SIZE paragraph text
// carrying on right beside it. Demanding body-size prose next to the label is
// what tells a shrunken label -- the abuse makes the label small and leaves
// the prose alone -- from a bold cell in a small-print table, and demanding
// it right beside the label keeps out the next column of a centered heading.
function paragraphLabel(doc, page, line) {
  return line.nfonts === 1 && BOLD_RE.test(line.font)
    && beside(page, line).some((n) => n.x0 < line.x1 + MERGE_GAP
      && Math.abs(n.size - doc.bodySize) <= BODY_TOL);
}

// The abstract: the page-1 prose under its heading, down to the first
// numbered heading. Only the left half of the page counts -- the right-hand
// column at that height is already section 1 -- which still covers an
// abstract stretched across both columns, as it starts at the block's left
// edge.
function abstractLines(doc) {
  const p1 = doc.pages[0];
  const head = p1.lines.find((l) => ABSTRACT_RE.test(l.text));
  if (!head) return [];
  const under = (l) => l.y0 > head.y1 && l.x0 < p1.width / 2;
  const end = Math.min(Infinity, ...p1.lines
    .filter((l) => under(l) && headingDepth(doc, l)).map((l) => l.y0));
  return p1.lines.filter((l) => solid(l) && under(l) && l.y1 < end);
}

// The lines playing each role whose size the template fixes, as
// [rule id, what the author sees, expected pt, lines]. Body pages only: the
// end matter may legitimately run denser (see analyze).
function* sizeRoles(doc, r) {
  const body = doc.pages.filter((p) => p.number <= doc.bodyEndPage);
  const lines = body.flatMap((p) => p.lines.filter(solid));
  yield ["abstract-size", "abstract lines", r.abstractPt, abstractLines(doc)];
  yield ["caption-size", "float captions", r.captionPt,
         lines.filter((l) => CAPTION_RE.test(l.text))];
  yield ["paragraph-size", "run-in \\paragraph labels", r.paragraphPt,
         body.flatMap((p) => p.lines.filter((l) => paragraphLabel(doc, p, l)))];
  for (const [i, want] of r.headingPt.entries()) {
    yield ["heading-size", `\\${"sub".repeat(i)}section headings`, want,
           lines.filter((l) => headingDepth(doc, l) === i + 1)];
  }
}

// The template fixes the size of the abstract, of float captions, of run-in
// \paragraph labels and of every heading level; setting any of them smaller
// reclaims space the 10 pt format reserves (larger is a deviation too, but
// not a squeeze). Each role is judged by its DOMINANT size, the way body text
// is (see checkFont): one \titleformat or \small explains every line it
// touches, and a stray inline formula cannot trip the rule.
function checkSizes(doc, r) {
  const findings = [];
  for (const [rule, what, want, lines] of sizeRoles(doc, r)) {
    const sizes = new Map();
    for (const l of lines) tally(sizes, l.size);
    const got = mode(sizes);
    if (got === undefined || Math.abs(got - want) <= r.sizeTol) continue;
    const off = lines.filter((l) => Math.abs(l.size - want) > r.sizeTol);
    findings.push(report("size",
      { rule, what, got, want, n: off.length,
        pages: new Set(off.map((l) => l.page)) },
      { page: off[0].page, boxes: off.map((l) => [l.page, asList(l)]) }));
  }
  return findings;
}

// Baselines must be 12 pt apart, checked per page so locally applied
// squeezing (e.g. savetrees' \linespread) cannot hide behind the average.
function checkLeading(doc, r) {
  const byPage = new Map();
  for (const [page, gap] of bodyGaps(doc)) {
    if (!byPage.has(page)) byPage.set(page, new Map());
    tally(byPage.get(page), gap);
  }
  const modes = new Map();
  for (const [page, counts] of byPage) {
    if (total(counts) >= MIN_GAPS) modes.set(page, mode(counts));
  }
  for (const limit of [r.leadingErr, r.leadingWarn]) {
    const bad = [...modes.keys()].filter((pg) => modes.get(pg) < limit)
      .sort((a, b) => a - b);
    if (bad.length) {
      return [report("leading", { pages: bad, sample: modes.get(bad[0]), r },
                     { page: bad[0], pages: bad })];
    }
  }
  return [];
}

// Most lines must lie entirely in one half of the page (heuristic).
function checkTwoColumn(doc, r) {
  const body = doc.pages.slice(0, r.bodyPages).flatMap((p) => p.lines);
  const mid = r.pageW / 2;
  const split = body.filter((l) => l.x1 < mid || l.x0 > mid).length;
  if (body.length && split / body.length < COLUMN_SHARE) {
    return [report("two-column")];
  }
  return [];
}

// Page 1 is laid out to a fixed shape: the title block runs the full width of
// the text block, and below it -- from the abstract on -- the body is in two
// columns all the way down. So nothing under the title block may reach across
// the gutter: not text (an abstract stretched over both columns reclaims the
// whole second column of the front matter), and not a graphic (page 1 has no
// room for a two-column float, which is why LaTeX defers one placed there).
function checkPageOne(doc, edges) {
  const p1 = doc.pages[0];
  const head = p1.lines.find((l) => ABSTRACT_RE.test(l.text));
  if (!head) return [];         // nothing delimits the title block
  const spans = (x0, x1) => x0 < edges.end - COLUMN_EDGE_TOL
                         && x1 > edges.start + COLUMN_EDGE_TOL;
  const line = p1.lines.filter((l) => solid(l) && l.y0 >= head.y0
                                   && spans(l.x0, l.x1))
                       .sort((a, b) => (b.x1 - b.x0) - (a.x1 - a.x0))[0];
  const gfx = p1.gfx.find((g) => g.y0 >= head.y0 && spans(g.x0, g.x1));
  if (!line && !gfx) return [];
  const what = line ? `text ("${line.text.slice(0, 40)}")` : "a graphic";
  return [report("two-column-page-1", { what },
                 { page: 1, bbox: asList(line || gfx) })];
}

// Two things about the gutter between the columns, from the one measurement
// of where the columns are (columnEdges):
//
//   column-sep  -- it must not be narrowed. The space taken from it widens
//                  both columns and fits more text on every line, while the
//                  text block as a whole stays the size it should be.
//   two-column  -- page 1 must keep it clear below the title block, and the
//                  body pages must keep it clear. A page whose lines
//                  mostly reach across it is set in one column. A full-page
//                  float is laid out that way too, so a few such pages only
//                  warn; more than that is the obvious mistake of submitting
//                  a paper in one column.
function checkColumnSep(doc, r) {
  if (checkTwoColumn(doc, r).length) return [];   // reported there instead
  const edges = columnEdges(doc);
  if (edges.n < MIN_COLUMN_LINES) return [];
  const findings = [];
  const gap = Math.round((edges.start - edges.end) * 10) / 10;
  // for the web UI: the measured gutter next to the template's, both anchored
  // at the left column's edge and as tall as the block
  const y0 = r.blockY0, y1 = r.blockY0 + r.blockH;
  doc.gutter = { pt: gap,
                 measured: [edges.end, y0, edges.start, y1],
                 allowed: [edges.end, y0, edges.end + r.columnSep, y1] };
  if (gap < r.columnSep - r.columnSepTol) {
    findings.push(report("column-sep", { gap, r }));
  }
  // reaching ACROSS the gutter means reaching into both columns: a line that
  // merely overruns its own column pokes into the gutter and no further
  const across = (l) => l.x0 < edges.end - COLUMN_EDGE_TOL
                      && l.x1 > edges.start + COLUMN_EDGE_TOL;
  findings.push(...checkPageOne(doc, edges));
  const wide = [];
  for (const p of doc.pages) {
    if (p.number > doc.bodyEndPage) continue;
    const lines = solidLines(p);
    if (lines.length >= MIN_COLUMN_LINES
        && lines.filter(across).length > lines.length * GUTTER_SHARE) {
      wide.push(p.number);
    }
  }
  if (wide.length) {
    findings.push(report("two-column-pages", { pages: wide, r },
                         { page: wide[0], pages: wide }));
  }
  return findings;
}

// Where the two columns begin and end, over the whole document: justified
// prose starts every right-column line at the same x and ends every
// left-column line at the same x, so the DOMINANT value of each is that
// column's edge -- an indented first line, a short last line, or a float's
// cells cannot outvote it. `n` is how many lines the weaker side was measured
// on. A line spanning both columns belongs to neither and is not counted.
function columnEdges(doc) {
  const ends = new Map(), starts = new Map();
  for (const p of doc.pages) {
    const mid = p.width / 2;
    for (const l of solidLines(p)) {
      if (l.x1 < mid) tally(ends, Math.round(l.x1 * 10) / 10);
      else if (l.x0 > mid) tally(starts, Math.round(l.x0 * 10) / 10);
    }
  }
  return { end: mode(ends), start: mode(starts),
           n: Math.min(total(ends), total(starts)) };
}

// Whitespace above section headings must not be compressed: the template
// leaves >= ~12.6 pt, titlesec/savetrees-style abuse ~6-8 pt.
function checkHeadingSpace(doc, r) {
  const squeezed = [];
  for (const p of doc.pages) {
    const left = p.lines.filter((l) => l.x1 < p.width / 2);
    const right = p.lines.filter((l) => l.x0 > p.width / 2);
    for (const col of [left, right]) {
      col.sort((a, b) => a.y0 - b.y0); // top to bottom
      for (let i = 1; i < col.length; i++) {
        const above = col[i - 1], line = col[i];
        const gap = line.y0 - above.y1;
        // a run-in \paragraph{} / description label is a bold body-size
        // lead-in whose paragraph text continues on the same baseline to its
        // right (its small gap above is the template's own); a true section
        // heading stands alone on its line. (nfonts === 1 catches the case
        // where the label and its text share one extracted line.)
        const runIn = p.lines.some((n) => n !== line
          && Math.abs(n.baseline - line.baseline) < 2
          && n.x0 >= line.x1 - 2 && n.x0 < line.x0 + p.width / 2);
        // stacked headings get LaTeX's own reduced skip (\addvspace takes the
        // maximum of the pending glue, not the sum), not the author's
        const stacked = isHeading(doc, above);
        if (gap > 0 && gap < r.headingGap && line.nfonts === 1 && !runIn
            && !stacked && SECTION_RE.test(line.text) && isHeading(doc, line)) {
          squeezed.push([p.number, line]);
        }
      }
    }
  }
  if (squeezed.length < MIN_SQUEEZED) return [];
  const pages = new Set(squeezed.map(([pno]) => pno));
  return [report("heading-space",
    { n: squeezed.length, pages: [...pages] },
    { page: Math.min(...pages), pages,
      boxes: squeezed.map(([pno, l]) => [pno, asList(l)]) })];
}

// Page-1 front matter, checked three ways. The title is the large centered
// lines up top; the abstract heading marks the top of the body.
//   title-space  -- the \maketitle whitespace below the title is not trimmed.
//   front-matter -- the body does not start too high (front matter reserves
//                   its space); an empty or anonymized author block is fine.
//   anonymity    -- IF the author block names people, it should look blinded.
function checkFrontMatter(doc, r) {
  const p1 = doc.pages[0];
  const title = p1.lines.filter((l) => l.size >= TITLE_MIN && l.size <= TITLE_MAX
                                    && l.y0 < p1.height / 2);
  if (!title.length) return [];
  const findings = [];
  const titleBottom = Math.max(...title.map((l) => l.y1));
  const below = p1.lines.filter((l) => solid(l) && l.y0 > titleBottom)
                        .sort((a, b) => a.y0 - b.y0)[0];
  const gap = below ? below.y0 - titleBottom : null;
  doc.titleGap = gap;                 // reported in stats (threshold calibration)
  if (gap !== null && gap < r.titleGapWarn) {
    findings.push(report("title-space", { gap, r },
                         { page: 1, bbox: asList(below) }));
  }
  const abstract = p1.lines.find((l) => ABSTRACT_RE.test(l.text));
  if (abstract && abstract.y0 < r.bodyStartMin) {
    findings.push(report("front-matter", { top: abstract.y0, r },
                         { page: 1, bbox: asList(abstract) }));
  }
  // the author block sits between the title and the abstract; we only check
  // it for anonymity when it actually names someone (an empty block, or the
  // unfilled template placeholder, is allowed)
  const block = abstract
    ? p1.lines.filter((l) => solid(l) && l.y0 > titleBottom
                          && l.y1 < abstract.y0)
    : [];
  const blinded = (l) => ANON_RE.test(l.text) || PLACEHOLDER_RE.test(l.text);
  if (block.length && !block.some(blinded)) {
    const affil = block.find((l) => AFFIL_RE.test(l.text));
    const shown = affil || block[0];
    findings.push(report("anonymity", { text: shown.text, affil: !!affil },
                         { page: 1, bbox: asList(shown) }));
  }
  return findings;
}

// The main body must fit in the page limit. The body ends where doc.bodyEnd
// (the first appendix or References heading) begins: the CFP places the
// mandatory appendices after the body, and they do NOT count toward the
// limit. So the body fits iff that heading starts within the limit, or opens
// the very next page (the body then used exactly bodyPages full pages) --
// body text before it on that page means the body ran on. Note that the top
// of a column is not the top of a page: end matter heading the RIGHT column
// still leaves a full column of body text beside it.
function checkPageLimit(doc, r) {
  const end = doc.bodyEnd;
  if (!end) return [report("page-limit-unknown", { r })];
  const spilled = end.page > r.bodyPages + 1
    || (end.page === r.bodyPages + 1 && bodyPrecedes(doc, end));
  return spilled
    ? [report("page-limit-exceeded", { text: end.text, page: end.page, r },
              { page: end.page, bbox: asList(end) })]
    : [];
}

// Body text before `end` on its page, in reading order. Only body-size prose
// counts: a figure or table carried over from the previous page is not the
// body running on.
function bodyPrecedes(doc, end) {
  const p = doc.pages[end.page - 1];
  const column = (l) => (l.x0 > p.width / 2 ? 1 : 0);
  return p.lines.some((l) => solid(l)
    && Math.abs(l.size - doc.bodySize) <= BODY_TOL
    && (column(l) < column(end)
        || (column(l) === column(end) && l.y1 <= end.y0)));
}

// The CFP appendices must be present (required -> error, else warning).
function checkRequiredSections(doc, r) {
  const findings = [];
  for (const [rule, title, pattern, required] of r.sections) {
    if (!doc.endMatter.some((l) => pattern.test(l.text))) {
      findings.push(report("section-missing", { rule, title, required }));
    }
  }
  return findings;
}

// Submissions are anonymized: no author name in the PDF metadata. A field
// that is itself blinded ("Anonymous Submission", the unfilled template
// placeholder) names nobody, so it is fine.
function checkMetadata(doc, r) {
  const author = (doc.author || "").trim();
  if (!author || ANON_RE.test(author) || PLACEHOLDER_RE.test(author)) return [];
  return [report("metadata", { author })];
}

const CHECKS = [checkPageSize, checkTextBlock, checkFont, checkSizes,
                checkLeading, checkTwoColumn, checkColumnSep,
                checkHeadingSpace, checkFrontMatter, checkPageLimit,
                checkRequiredSections, checkMetadata];

// --- entry points -------------------------------------------------------------
// -----------------------------------------------------------------------------

// Open PDF bytes (ArrayBuffer or Uint8Array) as a MuPDF document.
// The caller owns it: call .destroy() when done, or keep it for rendering.
export function openDocument(data) {
  return mupdf.Document.openDocument(data, "application/pdf");
}

// Check an already-opened document; returns a JSON-able result.
export function checkDocument(mupdfDoc, rules = RULES) {
  let doc;
  try {
    if (mupdfDoc.needsPassword()) throw new Error("the file is password-protected");
    doc = analyze(mupdfDoc, rules);
  } catch (exc) {
    return { version: VERSION, ok: false, stats: {},
             findings: [report("parse", { verb: "analyze",
                                          error: exc.message })] };
  }
  const findings = CHECKS.flatMap((check) => check(doc, rules));
  findings.sort((a, b) => (a.level !== "error") - (b.level !== "error"));
  const refs = doc.endMatter.find((l) => REFS_RE.test(l.text)) || null;
  const leading = new Map();
  for (const [, gap] of bodyGaps(doc)) tally(leading, gap);
  // where the References and each present appendix begin, in page order
  const landmarks = [refs, ...rules.sections.map(([, , p]) =>
      doc.endMatter.find((l) => p.test(l.text)))]
    .filter(Boolean)
    .map((h) => ({ text: h.text.slice(0, 30), page: h.page, y: h.y0 }))
    .sort((a, b) => a.page - b.page || a.y - b.y);
  return {
    version: VERSION,
    ok: findings.length === 0,  // strict: any error or warning clears it
    findings,
    stats: {
      pages: doc.pages.length,
      body_font_pt: doc.bodySize,
      body_font_name: doc.bodyFont,
      leading_pt: leading.size ? mode(leading) : null,
      title_gap_pt: doc.titleGap === undefined ? null : doc.titleGap,
      gutter: doc.gutter || null,             // ui: measured vs allowed gutter
      refs_page: refs ? refs.page : null,
      landmarks,                              // References + appendices, by page
      body_pages_limit: rules.bodyPages,      // ui: "body limit" page caption
      block_window: [rules.blockX0, rules.blockY0,   // ui: green overlay
                     rules.blockX0 + rules.blockW, rules.blockY0 + rules.blockH],
      page_boxes: doc.pages.map((p) => asList(contentBBox(p))), // ui: blue
    },
  };
}

// Convenience one-shot: open, check, clean up.
export function checkPdf(data, rules = RULES) {
  let doc = null;
  try {
    doc = openDocument(data);
  } catch (exc) {
    return { version: VERSION, ok: false, stats: {},
             findings: [report("parse", { verb: "open",
                                          error: exc.message })] };
  }
  try {
    return checkDocument(doc, rules);
  } finally {
    doc.destroy();
  }
}

// Human-readable report, shared by the CLI and the web page's copy button.
export function formatReport(name, result) {
  const out = [`== ${name} (checker v${result.version})`];
  const s = result.stats;
  if (s.pages) {
    const marks = s.landmarks.length
      ? s.landmarks.map((m) => `${m.text} p.${m.page}`).join(", ")
      : "no References/appendix heading found";
    out.push(`   ${s.pages} pages | body font ${num(s.body_font_pt)} pt ` +
             `(${s.body_font_name}) | leading ` +
             `${s.leading_pt === null ? "?" : num(s.leading_pt)} pt`);
    out.push(`   end matter: ${marks}`);
  }
  for (const f of result.findings) {
    out.push(`   ${f.level.toUpperCase().padEnd(7)} [${f.rule}] ${f.message}`);
  }
  const errors = result.findings.filter((f) => f.level === "error").length;
  const warnings = result.findings.length - errors;
  const verdict = errors ? "ERROR" : warnings ? "WARNING" : "PASS";
  out.push(`   ${verdict}: ${errors} error(s), ${warnings} warning(s)`);
  return out.join("\n");
}
