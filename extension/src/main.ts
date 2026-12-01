import "./style.css";
import { countWithEncoder, loadO200kEncoder, type LocalEncoder } from "./core/tokenizer";
import { scanPrompt } from "./core/scanner";
import { splitPrompt, type SplitChunk, type SplitMode } from "./core/splitter";

const byId = <T extends HTMLElement>(id: string) => {
  const element = document.getElementById(id);
  if (!element) throw new Error(`Missing UI element: ${id}`);
  return element as T;
};

const promptInput = byId<HTMLTextAreaElement>("prompt-input");
const tokenStatus = byId<HTMLDivElement>("tokenizer-status");
const tokenCount = byId<HTMLElement>("token-count");
const remainingCount = byId<HTMLElement>("remaining-count");
const utilization = byId<HTMLElement>("utilization");
const meter = byId<HTMLDivElement>("meter-fill");
const meterTrack = byId<HTMLDivElement>("counter-panel").querySelector<HTMLElement>("[role=progressbar]");
const contextLimit = byId<HTMLInputElement>("context-limit");
const splitMode = byId<HTMLSelectElement>("split-mode");
const splitLimit = byId<HTMLInputElement>("part-limit");
const customDelimiter = byId<HTMLInputElement>("custom-delimiter");
const customDelimiterWrap = byId<HTMLDivElement>("custom-delimiter-wrap");
const splitButton = byId<HTMLButtonElement>("split-button");
const splitStatus = byId<HTMLDivElement>("split-status");
const chunksContainer = byId<HTMLDivElement>("chunks");
const copyAllButton = byId<HTMLButtonElement>("copy-all");
const scanStatus = byId<HTMLDivElement>("scan-status");
const findingsContainer = byId<HTMLDivElement>("findings");
const scanButton = byId<HTMLButtonElement>("scan-button");

let encoder: LocalEncoder | undefined;
let currentCount: number | null = null;
let chunks: SplitChunk[] = [];
let countTimer = 0;

function setTokenDashboard(value: number | null): void {
  currentCount = value;
  if (value === null) {
    tokenCount.textContent = "—";
    remainingCount.textContent = "—";
    utilization.textContent = "—";
    meter.style.width = "0%";
    meterTrack?.setAttribute("aria-valuenow", "0");
    return;
  }
  const limit = Number.parseInt(contextLimit.value, 10);
  const validLimit = Number.isInteger(limit) && limit > 0 ? limit : null;
  tokenCount.textContent = value.toLocaleString();
  if (!validLimit) {
    remainingCount.textContent = "Set a valid limit";
    utilization.textContent = "—";
    meter.style.width = "0%";
    meterTrack?.setAttribute("aria-valuenow", "0");
    return;
  }
  const remaining = Math.max(0, validLimit - value);
  const percent = Math.min(100, (value / validLimit) * 100);
  remainingCount.textContent = remaining.toLocaleString();
  utilization.textContent = `${percent.toFixed(1)}%`;
  meter.style.width = `${percent}%`;
  meterTrack?.setAttribute("aria-valuenow", String(Math.round(percent)));
}

function scheduleCount(): void {
  window.clearTimeout(countTimer);
  if (!encoder) {
    setTokenDashboard(null);
    return;
  }
  countTimer = window.setTimeout(() => {
    try {
      setTokenDashboard(countWithEncoder(encoder!, promptInput.value));
    } catch {
      setTokenDashboard(null);
      tokenStatus.textContent = "Token counting failed for this input.";
    }
  }, 140);
}

function announceCopy(message: string): void {
  splitStatus.textContent = message;
}

async function copyText(text: string): Promise<void> {
  try {
    await navigator.clipboard.writeText(text);
    announceCopy("Copied to clipboard.");
  } catch {
    announceCopy("Clipboard access failed. Select and copy the text manually.");
  }
}

function renderChunks(nextChunks: SplitChunk[]): void {
  chunks = nextChunks;
  chunksContainer.replaceChildren();
  copyAllButton.hidden = nextChunks.length === 0;
  nextChunks.forEach((chunk) => {
    const card = document.createElement("article");
    card.className = "chunk-card";
    const heading = document.createElement("div");
    heading.className = "chunk-heading";
    const title = document.createElement("strong");
    title.textContent = `Part ${chunk.part} of ${chunk.total}`;
    const count = document.createElement("span");
    count.className = "token-pill";
    count.textContent = `${chunk.tokenCount.toLocaleString()} tokens`;
    heading.append(title, count);
    const preview = document.createElement("pre");
    preview.className = "chunk-preview";
    preview.textContent = chunk.wrappedText;
    const button = document.createElement("button");
    button.className = "secondary-button small-button";
    button.type = "button";
    button.textContent = `Copy part ${chunk.part}`;
    button.addEventListener("click", () => void copyText(chunk.wrappedText));
    card.append(heading, preview, button);
    chunksContainer.append(card);
  });
}

function renderFindings(): void {
  findingsContainer.replaceChildren();
  const findings = scanPrompt(promptInput.value);
  if (findings.length === 0) {
    scanStatus.textContent = "No configured indicators matched. This is not a safety guarantee.";
    const empty = document.createElement("p");
    empty.className = "empty-state";
    empty.textContent = "No heuristic matches for this text.";
    findingsContainer.append(empty);
    return;
  }
  scanStatus.textContent = `${findings.length} rule indicator${findings.length === 1 ? "" : "s"} found. Review the excerpts; matches may be false positives.`;
  findings.forEach((finding) => {
    const card = document.createElement("article");
    card.className = "finding-card";
    const heading = document.createElement("div");
    heading.className = "finding-heading";
    const title = document.createElement("strong");
    title.textContent = `${finding.ruleId} · ${finding.category.replaceAll("_", " ")}`;
    const severity = document.createElement("span");
    severity.className = `severity ${finding.severity}`;
    severity.textContent = finding.severity;
    heading.append(title, severity);
    const description = document.createElement("p");
    description.textContent = finding.description;
    const evidenceLabel = document.createElement("span");
    evidenceLabel.className = "evidence-label";
    evidenceLabel.textContent = "Evidence excerpt";
    const evidence = document.createElement("pre");
    evidence.className = "evidence-text";
    evidence.textContent = finding.evidence;
    card.append(heading, description, evidenceLabel, evidence);
    findingsContainer.append(card);
  });
}

function activateTab(tab: "counter" | "scanner"): void {
  const counterTab = byId<HTMLButtonElement>("tab-counter");
  const scannerTab = byId<HTMLButtonElement>("tab-scanner");
  const counterPanel = byId<HTMLElement>("counter-panel");
  const scannerPanel = byId<HTMLElement>("scanner-panel");
  const isCounter = tab === "counter";
  counterTab.classList.toggle("active", isCounter);
  scannerTab.classList.toggle("active", !isCounter);
  counterTab.setAttribute("aria-selected", String(isCounter));
  scannerTab.setAttribute("aria-selected", String(!isCounter));
  counterPanel.hidden = !isCounter;
  scannerPanel.hidden = isCounter;
  (isCounter ? counterTab : scannerTab).focus();
}

byId<HTMLButtonElement>("tab-counter").addEventListener("click", () => activateTab("counter"));
byId<HTMLButtonElement>("tab-scanner").addEventListener("click", () => activateTab("scanner"));
byId<HTMLButtonElement>("clear-input").addEventListener("click", () => {
  promptInput.value = "";
  renderChunks([]);
  findingsContainer.replaceChildren();
  scanStatus.textContent = "Run a scan to review rule matches.";
  splitStatus.textContent = "";
  scheduleCount();
  promptInput.focus();
});
promptInput.addEventListener("input", scheduleCount);
contextLimit.addEventListener("input", () => setTokenDashboard(currentCount));
splitMode.addEventListener("change", () => {
  customDelimiterWrap.hidden = splitMode.value !== "custom";
});
splitButton.addEventListener("click", () => {
  if (!encoder) {
    splitStatus.textContent = "The local tokenizer is still loading.";
    return;
  }
  const maxTokens = Number.parseInt(splitLimit.value, 10);
  try {
    const nextChunks = splitPrompt(
      promptInput.value,
      { mode: splitMode.value as SplitMode, maxTokens, delimiter: customDelimiter.value },
      encoder,
    );
    renderChunks(nextChunks);
    splitStatus.textContent = nextChunks.length ? `Created ${nextChunks.length} lossless part${nextChunks.length === 1 ? "" : "s"}.` : "Enter text before splitting.";
  } catch (error) {
    renderChunks([]);
    splitStatus.textContent = error instanceof Error ? error.message : "Could not split this text.";
  }
});
copyAllButton.addEventListener("click", () => {
  if (chunks.length) void copyText(chunks.map((chunk) => chunk.wrappedText).join("\n\n---\n\n"));
});
scanButton.addEventListener("click", renderFindings);
byId<HTMLButtonElement>("theme-toggle").addEventListener("click", (event) => {
  const button = event.currentTarget as HTMLButtonElement;
  const dark = document.documentElement.dataset.theme !== "dark";
  document.documentElement.dataset.theme = dark ? "dark" : "light";
  button.setAttribute("aria-label", dark ? "Switch to light theme" : "Switch to dark theme");
});

void loadO200kEncoder()
  .then((loaded) => {
    encoder = loaded;
    tokenStatus.textContent = "o200k_base ready · loaded locally in this extension.";
    splitButton.disabled = false;
    scheduleCount();
  })
  .catch(() => {
    tokenStatus.textContent = "Could not load the bundled o200k_base tokenizer. Reinstall or rebuild the extension.";
    setTokenDashboard(null);
  });
