import type { LocalEncoder } from "./tokenizer";

export type SplitMode = "paragraph" | "sentence" | "markdown" | "custom";

export interface SplitOptions {
  mode: SplitMode;
  maxTokens: number;
  delimiter?: string;
}

export interface SplitChunk {
  part: number;
  total: number;
  content: string;
  contentTokens: number;
  tokenCount: number;
  wrappedText: string;
}

export type CountTokens = (text: string) => number;

const FINAL_SUFFIX = (total: number) =>
  `\n\nThis is Part ${total} of ${total}. You now have the full text. Please analyze.`;

function prefix(part: number, total: number, isFinal: boolean): string {
  const acknowledgement = `Part ${part} of ${total}. Acknowledge receipt by replying 'Part ${part} received'`;
  // The final part omits "and wait" so its handoff cannot contradict its final instruction.
  return `${acknowledgement}${isFinal ? "." : " and wait."}\n\n`;
}

function wrapped(content: string, part: number, total: number, isFinal: boolean): string {
  return `${prefix(part, total, isFinal)}${content}${isFinal ? FINAL_SUFFIX(total) : ""}`;
}

function splitOnPreservedDelimiter(text: string, delimiter: RegExp): string[] {
  const units: string[] = [];
  let start = 0;
  delimiter.lastIndex = 0;
  for (let match = delimiter.exec(text); match; match = delimiter.exec(text)) {
    const end = match.index + match[0].length;
    if (end <= start) {
      delimiter.lastIndex += 1;
      continue;
    }
    units.push(text.slice(start, end));
    start = end;
  }
  if (start < text.length) units.push(text.slice(start));
  return units.length ? units : [text];
}

function splitSentences(text: string): string[] {
  const boundary = /[.!?]+["'’”\)\]]*(?:[\t ]+|\r?\n+)/g;
  const units: string[] = [];
  let start = 0;
  for (let match = boundary.exec(text); match; match = boundary.exec(text)) {
    const whitespace = match[0].match(/(?:\r?\n+|[\t ]+)$/)?.[0] ?? "";
    const sentenceEnd = match.index + match[0].length - whitespace.length;
    const left = text.slice(start, sentenceEnd);
    const ending = left.match(/(?:^|\s)([A-Za-z](?:[A-Za-z.]*)\.)$/)?.[1];
    const abbreviations = new Set(["dr.", "mr.", "mrs.", "ms.", "prof.", "sr.", "jr.", "st.", "vs.", "etc.", "e.g.", "i.e.", "u.s.", "u.k."]);
    const initial = Boolean(ending && /^[A-Z]\.$/.test(ending));
    if (match[0].startsWith(".") && ending && (abbreviations.has(ending.toLowerCase()) || initial)) continue;
    units.push(text.slice(start, match.index + match[0].length));
    start = match.index + match[0].length;
  }
  if (start < text.length) units.push(text.slice(start));
  return units.length ? units : [text];
}

function splitMarkdownSections(text: string): string[] {
  const lines = splitOnPreservedDelimiter(text, /\r?\n/g);
  const sections: string[] = [];
  let current = "";
  for (const line of lines) {
    const contentLine = line.replace(/\r?\n$/, "");
    if (/^#{1,6}[\t ]+\S/.test(contentLine) && current) {
      sections.push(current);
      current = "";
    }
    current += line;
  }
  if (current) sections.push(current);
  return sections.length ? sections : [text];
}

export function decodeCustomDelimiter(value: string): string {
  return value.replace(/\\([nrt\\])/g, (_match, escape: string) => {
    if (escape === "n") return "\n";
    if (escape === "r") return "\r";
    if (escape === "t") return "\t";
    return "\\";
  });
}

export function segmentText(text: string, mode: SplitMode, delimiter?: string): string[] {
  if (text.length === 0) return [];
  switch (mode) {
    case "paragraph":
      return splitOnPreservedDelimiter(text, /\r?\n[\t ]*\r?\n+/g);
    case "sentence":
      return splitSentences(text);
    case "markdown":
      return splitMarkdownSections(text);
    case "custom": {
      const literal = decodeCustomDelimiter(delimiter ?? "");
      if (!literal) throw new Error("Enter a non-empty custom delimiter.");
      const units: string[] = [];
      let start = 0;
      let at = text.indexOf(literal, start);
      while (at !== -1) {
        const end = at + literal.length;
        units.push(text.slice(start, end));
        start = end;
        at = text.indexOf(literal, start);
      }
      if (start < text.length) units.push(text.slice(start));
      return units.length ? units : [text];
    }
  }
}

function splitByCountedCodePoints(text: string, tokenBudget: number, countTokens: CountTokens): string[] {
  const chunks: string[] = [];
  let current = "";
  for (const point of Array.from(text)) {
    const candidate = current + point;
    if (countTokens(candidate) <= tokenBudget) {
      current = candidate;
      continue;
    }
    if (!current) {
      throw new Error("This character cannot fit in the available token budget. Increase the per-part limit.");
    }
    chunks.push(current);
    current = point;
    if (countTokens(current) > tokenBudget) {
      throw new Error("The part limit is too small for the splitter wrapper. Increase the per-part limit.");
    }
  }
  if (current) chunks.push(current);
  return chunks;
}

function wrappedFits(content: string, part: number, total: number, maxTokens: number, countTokens: CountTokens): boolean {
  return countTokens(wrapped(content, part, total, false)) <= maxTokens &&
    countTokens(wrapped(content, part, total, true)) <= maxTokens;
}

function splitOversizedUnit(
  unit: string,
  part: number,
  total: number,
  maxTokens: number,
  countTokens: CountTokens,
): string[] {
  const emptyWrapperBudget = Math.max(
    countTokens(wrapped("", part, total, false)),
    countTokens(wrapped("", part, total, true)),
  );
  const contentBudget = maxTokens - emptyWrapperBudget - 2;
  if (contentBudget < 1) {
    throw new Error(`The ${maxTokens}-token limit cannot fit the part wrapper (about ${emptyWrapperBudget} tokens). Increase the limit.`);
  }
  return splitByCountedCodePoints(unit, contentBudget, countTokens);
}

/**
 * Greedily packs ordered source spans. Boundaries and delimiters are preserved;
 * an oversized semantic unit falls back to tokenizer-counted Unicode code-point
 * slices. Every final wrapped part is recounted before it is returned.
 */
export function splitPrompt(
  text: string,
  options: SplitOptions,
  encoder: LocalEncoder,
): SplitChunk[] {
  const { mode, maxTokens } = options;
  if (!Number.isInteger(maxTokens) || maxTokens < 1) {
    throw new Error("The per-part token limit must be a positive integer.");
  }
  let units = segmentText(text, mode, options.delimiter);
  if (units.length === 0) return [];

  let totalGuess = units.length;
  for (let attempt = 0; attempt < 16; attempt += 1) {
    const countTokens: CountTokens = (value) => encoder.encode(value).length;
    const groups: string[] = [];
    let current = "";
    let expanded = false;
    let index = 0;

    while (index < units.length) {
      const unit = units[index];
      const part = groups.length + 1;
      const candidate = current + unit;
      if (wrappedFits(candidate, part, totalGuess, maxTokens, countTokens)) {
        current = candidate;
        index += 1;
      } else if (current) {
        groups.push(current);
        current = "";
      } else {
        const pieces = splitOversizedUnit(unit, part, totalGuess, maxTokens, countTokens);
        if (pieces.length < 2) {
          throw new Error("A text segment exceeds the per-part limit. Choose another boundary mode or increase the limit.");
        }
        units.splice(index, 1, ...pieces);
        totalGuess = units.length;
        expanded = true;
        break;
      }
    }

    if (expanded) continue;
    if (current) groups.push(current);
    if (groups.length !== totalGuess) {
      totalGuess = groups.length;
      continue;
    }

    const chunks = groups.map((content, index) => {
      const part = index + 1;
      const isFinal = part === groups.length;
      const wrappedText = wrapped(content, part, groups.length, isFinal);
      return {
        part,
        total: groups.length,
        content,
        contentTokens: countTokens(content),
        tokenCount: countTokens(wrappedText),
        wrappedText,
      };
    });
    const overflow = chunks.find((chunk) => chunk.tokenCount > maxTokens);
    if (overflow) {
      const fragments = splitOversizedUnit(
        overflow.content,
        overflow.part,
        overflow.total,
        maxTokens,
        countTokens,
      );
      if (fragments.length < 2) {
        throw new Error("The final wrapper exceeded the limit. Increase the per-part limit and retry.");
      }
      units = groups.flatMap((group, groupIndex) => groupIndex === overflow.part - 1 ? fragments : [group]);
      totalGuess = units.length;
      continue;
    }
    return chunks;
  }
  throw new Error("Part labels did not converge under this token limit. Raise the limit and try again.");
}
