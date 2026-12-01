import { RangeSetBuilder, StateEffect, StateField } from "@codemirror/state";
import type { Extension } from "@codemirror/state";
import { Decoration, EditorView, WidgetType } from "@codemirror/view";
import type { DecorationSet } from "@codemirror/view";
import type { RemoteCursor } from "./presence.ts";

export interface LocalCursorPosition {
  line: number;
  ch: number;
  endLine: number;
  endCh: number;
}

class RemoteCursorWidget extends WidgetType {
  readonly #name: string;
  readonly #color: string;

  constructor(name: string, color: string) {
    super();
    this.#name = name;
    this.#color = color;
  }

  override eq(other: WidgetType): boolean {
    return other instanceof RemoteCursorWidget && other.#name === this.#name && other.#color === this.#color;
  }

  toDOM(): HTMLElement {
    const wrap = document.createElement("span");
    wrap.className = "cs-cursor-wrap";
    wrap.style.setProperty("--cs-cursor-color", this.#color);

    const bar = document.createElement("span");
    bar.className = "cs-cursor-bar";
    wrap.appendChild(bar);

    const label = document.createElement("span");
    label.className = "cs-cursor-label";
    label.textContent = this.#name;
    wrap.appendChild(label);

    return wrap;
  }

  override ignoreEvent(): boolean {
    return true;
  }
}

export const setRemoteCursorsEffect = StateEffect.define<readonly RemoteCursor[]>();

function clampOffset(doc: EditorView["state"]["doc"], line0: number, ch: number): number {
  if (doc.lines <= 0) return 0;
  const lineNumber = Math.max(1, Math.min(doc.lines, line0 + 1));
  const lineObj = doc.line(lineNumber);
  return Math.max(lineObj.from, Math.min(lineObj.to, lineObj.from + Math.max(0, ch)));
}

const remoteCursorField = StateField.define<DecorationSet>({
  create() {
    return Decoration.none;
  },
  update(decorations, tr) {
    let mapped = decorations.map(tr.changes);
    for (const effect of tr.effects) {
      if (!effect.is(setRemoteCursorsEffect)) continue;
      const items: { from: number; to: number; deco: Decoration }[] = [];
      for (const cursor of effect.value) {
        const headPos = clampOffset(tr.state.doc, cursor.line, cursor.ch);
        const anchorPos = cursor.endLine !== undefined && cursor.endCh !== undefined
          ? clampOffset(tr.state.doc, cursor.endLine, cursor.endCh)
          : headPos;
        const selFrom = Math.min(headPos, anchorPos);
        const selTo = Math.max(headPos, anchorPos);
        if (selTo > selFrom) {
          items.push({
            from: selFrom,
            to: selTo,
            deco: Decoration.mark({
              class: "cs-cursor-sel",
              attributes: { style: `--cs-cursor-color: ${cursor.color}` },
            }),
          });
        }
        items.push({
          from: headPos,
          to: headPos,
          deco: Decoration.widget({
            widget: new RemoteCursorWidget(cursor.deviceName, cursor.color),
            side: 1,
          }),
        });
      }
      items.sort((a, b) => a.from - b.from || a.to - b.to);
      const builder = new RangeSetBuilder<Decoration>();
      for (const item of items) builder.add(item.from, item.to, item.deco);
      mapped = builder.finish();
    }
    return mapped;
  },
  provide: (field) => EditorView.decorations.from(field),
});

export function createLiveCursorExtension(
  onUpdate: (view: EditorView, pos: LocalCursorPosition, docChanged: boolean) => void,
): Extension {
  const listener = EditorView.updateListener.of((update) => {
    if (!update.selectionSet && !update.docChanged) return;
    const sel = update.state.selection.main;
    const headLine = update.state.doc.lineAt(sel.head);
    const anchorLine = update.state.doc.lineAt(sel.anchor);
    onUpdate(update.view, {
      line: headLine.number - 1,
      ch: sel.head - headLine.from,
      endLine: anchorLine.number - 1,
      endCh: sel.anchor - anchorLine.from,
    }, update.docChanged);
  });
  return [remoteCursorField, listener];
}
