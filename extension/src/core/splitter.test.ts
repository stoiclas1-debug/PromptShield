import { beforeAll, describe, expect, it } from "vitest";
import { countWithEncoder, loadO200kEncoder, type LocalEncoder } from "./tokenizer";
import { decodeCustomDelimiter, segmentText, splitPrompt } from "./splitter";

let encoder: LocalEncoder;
const count = (text: string) => countWithEncoder(encoder, text);

beforeAll(async () => {
  encoder = await loadO200kEncoder();
});

describe("lossless prompt splitting", () => {
  it("preserves paragraph separators including CRLF and assigns them to the previous unit", () => {
    const source = "First paragraph.\r\n\r\nSecond paragraph.\n\nThird.";
    const units = segmentText(source, "paragraph");
    expect(units.join("")).toBe(source);
    expect(units[0]).toBe("First paragraph.\r\n\r\n");
  });

  it("recognizes ordinary sentence boundaries while retaining abbreviations and initials", () => {
    const source = "Dr. Smith met J. Lee. Then e.g. wait. U.S. policy applies. Done.";
    const units = segmentText(source, "sentence");
    expect(units.join("")).toBe(source);
    expect(units).toEqual([
      "Dr. Smith met J. Lee. ",
      "Then e.g. wait. ",
      "U.S. policy applies. ",
      "Done.",
    ]);
  });

  it("groups Markdown ATX headings without claiming Setext parsing", () => {
    const source = "Intro\n\n# One\nbody\n## Two\r\nmore";
    const units = segmentText(source, "markdown");
    expect(units).toEqual(["Intro\n\n", "# One\nbody\n", "## Two\r\nmore"]);
    expect(units.join("")).toBe(source);
  });

  it("treats custom delimiters literally and decodes escaped whitespace", () => {
    expect(decodeCustomDelimiter("\\n---\\r\\n")).toBe("\n---\r\n");
    const source = "alpha\n---\nbeta\n---\ngamma";
    const units = segmentText(source, "custom", "\\n---\\n");
    expect(units).toEqual(["alpha\n---\n", "beta\n---\n", "gamma"]);
    expect(units.join("")).toBe(source);
  });

  it("packs ordered paragraph units and recounts every complete wrapper", () => {
    const source = Array.from({ length: 18 }, (_, index) => `Block ${index + 1}: ${"careful review ".repeat(10)}`).join("\n\n");
    const chunks = splitPrompt(source, { mode: "paragraph", maxTokens: 110 }, encoder);
    expect(chunks.length).toBeGreaterThan(1);
    expect(chunks.map((chunk) => chunk.content).join("")).toBe(source);
    expect(chunks.every((chunk) => chunk.tokenCount === count(chunk.wrappedText))).toBe(true);
    expect(chunks.every((chunk) => chunk.tokenCount <= 110)).toBe(true);
    expect(chunks.at(-1)?.wrappedText).toContain("You now have the full text. Please analyze.");
    expect(chunks.at(-1)?.wrappedText).not.toContain("and wait.");
  });

  it("handles part labels above nine with a converged total and strict counts", () => {
    const source = Array.from({ length: 15 }, (_, index) => `Entry ${index + 1}: ${"word ".repeat(45)}`).join("\n\n");
    const chunks = splitPrompt(source, { mode: "paragraph", maxTokens: 100 }, encoder);
    expect(chunks.length).toBeGreaterThanOrEqual(10);
    expect(chunks.every((chunk) => chunk.total === chunks.length)).toBe(true);
    expect(chunks.every((chunk) => chunk.tokenCount === count(chunk.wrappedText) && chunk.tokenCount <= 100)).toBe(true);
    expect(chunks.map((chunk) => chunk.content).join("")).toBe(source);
  });

  it("falls back to tokenizer-counted Unicode-safe slices for an oversized atomic unit", () => {
    const source = "🙂alpha beta gamma delta ".repeat(30);
    const chunks = splitPrompt(source, { mode: "paragraph", maxTokens: 80 }, encoder);
    expect(chunks.length).toBeGreaterThan(1);
    expect(chunks.map((chunk) => chunk.content).join("")).toBe(source);
    expect(chunks.every((chunk) => chunk.tokenCount <= 80 && count(chunk.wrappedText) === chunk.tokenCount)).toBe(true);
  });

  it("returns no parts for empty text and rejects invalid limits or delimiters", () => {
    expect(splitPrompt("", { mode: "paragraph", maxTokens: 100 }, encoder)).toEqual([]);
    expect(() => splitPrompt("text", { mode: "paragraph", maxTokens: 0 }, encoder)).toThrow(/positive integer/);
    expect(() => segmentText("text", "custom", "")).toThrow(/non-empty/);
  });

  it("rejects a limit too small even for the handoff wrapper", () => {
    expect(() => splitPrompt("tiny", { mode: "paragraph", maxTokens: 1 }, encoder)).toThrow(/wrapper/);
  });
});
