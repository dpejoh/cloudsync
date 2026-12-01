// Clean zero-dependency 3-way line merge for UTF-8 Markdown/text files

interface EditHunk {
  baseStart: number;
  baseEnd: number;
  replacement: string[];
}

export type MergeOutcome =
  | { kind: "merged"; text: string }
  | { kind: "conflict"; markedText: string; conflictCount: number };

const maxLcsProduct = 400_000;

function splitLines(input: string): { lines: string[]; eol: string; trailingNewline: boolean } {
  const eol = input.includes("\r\n") ? "\r\n" : "\n";
  if (input === "") return { lines: [], eol, trailingNewline: false };
  const normalized = input.replace(/\r\n/g, "\n");
  const trailingNewline = normalized.endsWith("\n");
  const body = trailingNewline ? normalized.slice(0, -1) : normalized;
  return { lines: body === "" ? [] : body.split("\n"), eol, trailingNewline };
}

function joinLines(lines: readonly string[], eol: string, trailingNewline: boolean): string {
  if (lines.length === 0) return trailingNewline ? eol : "";
  return lines.join(eol) + (trailingNewline ? eol : "");
}

function diffToHunks(base: readonly string[], target: readonly string[]): EditHunk[] | null {
  // Trim common prefix and suffix first
  let start = 0;
  while (start < base.length && start < target.length && base[start] === target[start]) start++;
  let endBase = base.length - 1;
  let endTarget = target.length - 1;
  while (endBase >= start && endTarget >= start && base[endBase] === target[endTarget]) {
    endBase--;
    endTarget--;
  }

  const midBase = base.slice(start, endBase + 1);
  const midTarget = target.slice(start, endTarget + 1);
  if (midBase.length === 0 && midTarget.length === 0) return [];
  if (midBase.length * midTarget.length > maxLcsProduct) return null;

  const m = midBase.length;
  const n = midTarget.length;
  const stride = n + 1;
  const dp = new Int32Array((m + 1) * stride);
  for (let i = m - 1; i >= 0; i--) {
    for (let j = n - 1; j >= 0; j--) {
      if (midBase[i] === midTarget[j]) {
        dp[i * stride + j] = dp[(i + 1) * stride + (j + 1)]! + 1;
      } else {
        dp[i * stride + j] = Math.max(dp[(i + 1) * stride + j]!, dp[i * stride + (j + 1)]!);
      }
    }
  }

  const hunks: EditHunk[] = [];
  let i = 0;
  let j = 0;
  while (i < m || j < n) {
    if (i < m && j < n && midBase[i] === midTarget[j]) {
      i++;
      j++;
      continue;
    }
    const baseStart = start + i;
    const replacement: string[] = [];
    while (i < m || j < n) {
      if (i < m && j < n && midBase[i] === midTarget[j]) break;
      if (i < m && (j === n || dp[(i + 1) * stride + j]! >= dp[i * stride + (j + 1)]!)) {
        i++;
      } else {
        replacement.push(midTarget[j]!);
        j++;
      }
    }
    hunks.push({ baseStart, baseEnd: start + i, replacement });
  }
  return hunks;
}

function arraysEqual(a: readonly string[], b: readonly string[]): boolean {
  if (a.length !== b.length) return false;
  for (let i = 0; i < a.length; i++) {
    if (a[i] !== b[i]) return false;
  }
  return true;
}

function hunksOverlap(a: EditHunk, b: EditHunk): boolean {
  // Pure insertions at the exact same position overlap; otherwise ranges [start, end) overlap if they intersect
  if (a.baseStart === a.baseEnd && b.baseStart === b.baseEnd) {
    return a.baseStart === b.baseStart;
  }
  if (a.baseStart === a.baseEnd) {
    return a.baseStart >= b.baseStart && a.baseStart <= b.baseEnd;
  }
  if (b.baseStart === b.baseEnd) {
    return b.baseStart >= a.baseStart && b.baseStart <= a.baseEnd;
  }
  return a.baseStart < b.baseEnd && b.baseStart < a.baseEnd;
}

export function merge3(
  baseText: string,
  localText: string,
  remoteText: string,
  labels: { local?: string; remote?: string } = {},
): MergeOutcome {
  if (localText === remoteText) return { kind: "merged", text: localText };
  if (localText === baseText) return { kind: "merged", text: remoteText };
  if (remoteText === baseText) return { kind: "merged", text: localText };

  const base = splitLines(baseText);
  const local = splitLines(localText);
  const remote = splitLines(remoteText);
  const eol = local.eol;
  const trailing = local.trailingNewline || remote.trailingNewline;

  const localHunks = diffToHunks(base.lines, local.lines);
  const remoteHunks = diffToHunks(base.lines, remote.lines);
  if (localHunks === null || remoteHunks === null) {
    // File too large for exact LCS; emit whole-file conflict markers
    const marked = [
      `<<<<<<< ${labels.local ?? "Local"}`,
      ...local.lines,
      "=======",
      ...remote.lines,
      `>>>>>>> ${labels.remote ?? "Remote"}`,
    ];
    return { kind: "conflict", markedText: joinLines(marked, eol, trailing), conflictCount: 1 };
  }

  const out: string[] = [];
  let cursor = 0;
  let li = 0;
  let ri = 0;
  let conflictCount = 0;

  while (li < localHunks.length || ri < remoteHunks.length) {
    const lh = localHunks[li];
    const rh = remoteHunks[ri];

    if (lh && (!rh || (lh.baseEnd <= rh.baseStart && !hunksOverlap(lh, rh)))) {
      out.push(...base.lines.slice(cursor, lh.baseStart));
      out.push(...lh.replacement);
      cursor = lh.baseEnd;
      li++;
      continue;
    }

    if (rh && (!lh || (rh.baseEnd <= lh.baseStart && !hunksOverlap(lh, rh)))) {
      out.push(...base.lines.slice(cursor, rh.baseStart));
      out.push(...rh.replacement);
      cursor = rh.baseEnd;
      ri++;
      continue;
    }

    // Overlapping region: group all mutually overlapping hunks from both sides
    let groupStart = Math.min(lh!.baseStart, rh!.baseStart);
    let groupEnd = Math.max(lh!.baseEnd, rh!.baseEnd);
    const localGroup: EditHunk[] = [];
    const remoteGroup: EditHunk[] = [];

    let expanded = true;
    while (expanded) {
      expanded = false;
      while (li < localHunks.length) {
        const next = localHunks[li]!;
        if (next.baseStart <= groupEnd) {
          localGroup.push(next);
          groupStart = Math.min(groupStart, next.baseStart);
          groupEnd = Math.max(groupEnd, next.baseEnd);
          li++;
          expanded = true;
        } else {
          break;
        }
      }
      while (ri < remoteHunks.length) {
        const next = remoteHunks[ri]!;
        if (next.baseStart <= groupEnd) {
          remoteGroup.push(next);
          groupStart = Math.min(groupStart, next.baseStart);
          groupEnd = Math.max(groupEnd, next.baseEnd);
          ri++;
          expanded = true;
        } else {
          break;
        }
      }
    }

    out.push(...base.lines.slice(cursor, groupStart));

    const applyGroup = (group: EditHunk[]): string[] => {
      const rendered: string[] = [];
      let pos = groupStart;
      for (const h of group) {
        rendered.push(...base.lines.slice(pos, h.baseStart));
        rendered.push(...h.replacement);
        pos = h.baseEnd;
      }
      rendered.push(...base.lines.slice(pos, groupEnd));
      return rendered;
    };

    const localSlice = applyGroup(localGroup);
    const remoteSlice = applyGroup(remoteGroup);

    if (arraysEqual(localSlice, remoteSlice)) {
      out.push(...localSlice);
    } else {
      conflictCount++;
      out.push(`<<<<<<< ${labels.local ?? "Local"}`);
      out.push(...localSlice);
      out.push("=======");
      out.push(...remoteSlice);
      out.push(`>>>>>>> ${labels.remote ?? "Remote"}`);
    }
    cursor = groupEnd;
  }

  out.push(...base.lines.slice(cursor));
  const text = joinLines(out, eol, trailing);
  if (conflictCount === 0) return { kind: "merged", text };
  return { kind: "conflict", markedText: text, conflictCount };
}

const mergeableExtensions = new Set(["md", "txt", "css", "yml", "yaml", "csv"]);

export function isAutoMergeablePath(path: string): boolean {
  const slash = path.lastIndexOf("/");
  const name = path.slice(slash + 1);
  const dot = name.lastIndexOf(".");
  if (dot <= 0) return false;
  return mergeableExtensions.has(name.slice(dot + 1).toLowerCase());
}
