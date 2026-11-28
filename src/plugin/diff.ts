export interface DiffLine {
  kind: "same" | "add" | "remove";
  text: string;
  oldLine?: number;
  newLine?: number;
}

export interface DiffResult {
  lines: DiffLine[];
  added: number;
  removed: number;
  truncated: boolean;
}

const maxLcsProduct = 400_000;

function splitLines(input: string): string[] {
  if (input === "") return [];
  return input.replace(/\r\n/g, "\n").split("\n");
}

export function diffText(oldText: string, newText: string): DiffResult {
  const a = splitLines(oldText);
  const b = splitLines(newText);

  // Trim identical prefix and suffix first for speed
  let start = 0;
  while (start < a.length && start < b.length && a[start] === b[start]) start++;
  let endA = a.length - 1;
  let endB = b.length - 1;
  while (endA >= start && endB >= start && a[endA] === b[endB]) {
    endA--;
    endB--;
  }

  const lines: DiffLine[] = [];
  for (let i = 0; i < start; i++) {
    lines.push({ kind: "same", text: a[i]!, oldLine: i + 1, newLine: i + 1 });
  }

  const midA = a.slice(start, endA + 1);
  const midB = b.slice(start, endB + 1);
  let added = 0;
  let removed = 0;
  let truncated = false;

  if (midA.length === 0 && midB.length === 0) {
    // Identical
  } else if (midA.length * midB.length > maxLcsProduct) {
    truncated = true;
    for (let i = 0; i < midA.length; i++) {
      lines.push({ kind: "remove", text: midA[i]!, oldLine: start + i + 1 });
      removed++;
    }
    for (let j = 0; j < midB.length; j++) {
      lines.push({ kind: "add", text: midB[j]!, newLine: start + j + 1 });
      added++;
    }
  } else {
    const m = midA.length;
    const n = midB.length;
    const dp = new Int32Array((m + 1) * (n + 1));
    const stride = n + 1;
    for (let i = m - 1; i >= 0; i--) {
      for (let j = n - 1; j >= 0; j--) {
        if (midA[i] === midB[j]) {
          dp[i * stride + j] = dp[(i + 1) * stride + (j + 1)]! + 1;
        } else {
          dp[i * stride + j] = Math.max(dp[(i + 1) * stride + j]!, dp[i * stride + (j + 1)]!);
        }
      }
    }
    let i = 0;
    let j = 0;
    while (i < m && j < n) {
      if (midA[i] === midB[j]) {
        lines.push({ kind: "same", text: midA[i]!, oldLine: start + i + 1, newLine: start + j + 1 });
        i++;
        j++;
      } else if (dp[(i + 1) * stride + j]! >= dp[i * stride + (j + 1)]!) {
        lines.push({ kind: "remove", text: midA[i]!, oldLine: start + i + 1 });
        removed++;
        i++;
      } else {
        lines.push({ kind: "add", text: midB[j]!, newLine: start + j + 1 });
        added++;
        j++;
      }
    }
    while (i < m) {
      lines.push({ kind: "remove", text: midA[i]!, oldLine: start + i + 1 });
      removed++;
      i++;
    }
    while (j < n) {
      lines.push({ kind: "add", text: midB[j]!, newLine: start + j + 1 });
      added++;
      j++;
    }
  }

  for (let i = endA + 1, j = endB + 1; i < a.length; i++, j++) {
    lines.push({ kind: "same", text: a[i]!, oldLine: i + 1, newLine: j + 1 });
  }

  return { lines, added, removed, truncated };
}
