import { App, Modal, Notice, Setting } from "obsidian";
import type CloudSyncPlugin from "../main.ts";
import { formatError } from "./shared.ts";

export class ExportKitModal extends Modal {
  readonly #plugin: CloudSyncPlugin;

  constructor(app: App, plugin: CloudSyncPlugin) {
    super(app);
    this.#plugin = plugin;
  }

  onOpen(): void {
    this.setTitle("Export universal recovery kit");
    const { contentEl } = this;
    contentEl.empty();

    let passphrase = "";
    const errorEl = contentEl.createEl("p", { cls: "cs-error" });
    const outputEl = contentEl.createDiv();

    new Setting(contentEl)
      .setName("Encryption passphrase")
      .setDesc("Protects the exported recovery kit (minimum 12 characters).")
      .addText((t) => {
        t.inputEl.type = "password";
        t.onChange((v) => { passphrase = v; });
      });

    new Setting(contentEl).addButton((btn) => btn.setButtonText("Generate kit").setCta().onClick(() => {
      errorEl.textContent = "";
      void this.#plugin.exportKit(passphrase).then((kit) => {
        outputEl.empty();
        outputEl.createEl("pre", { cls: "cs-code", text: kit });
        new Setting(outputEl).addButton((copyBtn) => copyBtn.setButtonText("Copy recovery kit").setCta().onClick(() => {
          void navigator.clipboard?.writeText(kit);
          new Notice("Recovery kit copied");
        }));
      }, (error: unknown) => { errorEl.textContent = formatError(error); });
    }));

    contentEl.appendChild(errorEl);
    contentEl.appendChild(outputEl);
  }
}

export class DisconnectModal extends Modal {
  readonly #plugin: CloudSyncPlugin;
  readonly #onDone: () => void;

  constructor(app: App, plugin: CloudSyncPlugin, onDone: () => void) {
    super(app);
    this.#plugin = plugin;
    this.#onDone = onDone;
  }

  onOpen(): void {
    this.setTitle("Disconnect this device?");
    const { contentEl } = this;
    contentEl.empty();

    contentEl.createEl("p", {
      text: "This removes the local CloudSync profile and saved session from this vault. Your local notes and remote vault history remain untouched.",
    });

    const footer = contentEl.createDiv({ cls: "modal-button-container" });
    footer.createEl("button", { text: "Cancel" }).addEventListener("click", () => this.close());
    footer.createEl("button", { text: "Disconnect", cls: "mod-warning" }).addEventListener("click", () => {
      void this.#plugin.disconnectDevice().then(() => {
        new Notice("CloudSync disconnected");
        this.close();
        this.#onDone();
      }, (error: unknown) => new Notice(formatError(error)));
    });
  }
}
