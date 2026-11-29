import { App, Modal, Notice, Setting } from "obsidian";
import type CloudSyncPlugin from "../main.ts";
import { formatError, renderQrSvg } from "./shared.ts";

class PairingModal extends Modal {
  readonly #pairingCode: string;
  readonly #expiresAtMs: number;
  readonly #vaultLabel: string;

  constructor(app: App, pairingCode: string, expiresAtMs: number, vaultLabel: string) {
    super(app);
    this.#pairingCode = pairingCode;
    this.#expiresAtMs = expiresAtMs;
    this.#vaultLabel = vaultLabel;
  }

  onOpen(): void {
    this.setTitle("Pair a new device");
    const { contentEl } = this;
    contentEl.empty();

    contentEl.createEl("p", {
      cls: "setting-item-description",
      text: `Scan this QR code or copy the pairing code into Obsidian on your other device (${this.#vaultLabel}). Expires ${new Date(this.#expiresAtMs).toLocaleTimeString()}.`,
    });

    const qrWrap = contentEl.createDiv({ cls: "cs-qr-wrap" });
    try {
      renderQrSvg(qrWrap, this.#pairingCode);
    } catch {
      qrWrap.createEl("p", { cls: "setting-item-description", text: "Copy the pairing code below." });
    }

    contentEl.createEl("pre", { cls: "cs-code", text: this.#pairingCode });

    const footer = contentEl.createDiv({ cls: "modal-button-container" });
    footer.createEl("button", { text: "Close" }).addEventListener("click", () => this.close());
    footer.createEl("button", { text: "Copy pairing code", cls: "mod-cta" }).addEventListener("click", () => {
      void navigator.clipboard?.writeText(this.#pairingCode);
      new Notice("Pairing code copied");
    });
  }
}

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

export class OwnerCredentialModal extends Modal {
  readonly #plugin: CloudSyncPlugin;
  readonly #onSaved: () => void;

  constructor(app: App, plugin: CloudSyncPlugin, onSaved: () => void) {
    super(app);
    this.#plugin = plugin;
    this.#onSaved = onSaved;
  }

  onOpen(): void {
    this.setTitle("Save owner credential");
    const { contentEl } = this;
    contentEl.empty();

    contentEl.createEl("p", {
      cls: "setting-item-description",
      text: "Optional. Stored encrypted with your passphrase so you can mint QR pairing codes right from Obsidian.",
    });

    let ownerCred = "";
    let passphrase = "";
    const errorEl = contentEl.createEl("p", { cls: "cs-error" });

    new Setting(contentEl)
      .setName("Owner credential")
      .addText((t) => {
        t.inputEl.type = "password";
        t.setPlaceholder("Paste owner credential").onChange((v) => { ownerCred = v; });
      });

    new Setting(contentEl)
      .setName("Passphrase")
      .addText((t) => {
        t.inputEl.type = "password";
        t.setPlaceholder("Device passphrase").onChange((v) => { passphrase = v; });
      });

    contentEl.appendChild(errorEl);

    const footer = contentEl.createDiv({ cls: "modal-button-container" });
    footer.createEl("button", { text: "Cancel" }).addEventListener("click", () => this.close());
    footer.createEl("button", { text: "Verify & save", cls: "mod-cta" }).addEventListener("click", () => {
      errorEl.textContent = "";
      void this.#plugin.saveOwnerCredential(passphrase, ownerCred).then(() => {
        new Notice("Owner credential saved");
        this.close();
        this.#onSaved();
      }, (error: unknown) => { errorEl.textContent = formatError(error); });
    });
  }
}

export class GeneratePairingModal extends Modal {
  readonly #plugin: CloudSyncPlugin;

  constructor(app: App, plugin: CloudSyncPlugin) {
    super(app);
    this.#plugin = plugin;
  }

  onOpen(): void {
    this.setTitle("Pair a new device");
    const { contentEl } = this;
    contentEl.empty();

    const hasOwner = this.#plugin.hasOwnerCredential;
    let passphrase = "";
    let oneTimeOwner = "";
    let targetCurrentVault = true;
    const errorEl = contentEl.createEl("p", { cls: "cs-error" });

    new Setting(contentEl)
      .setName("Passphrase")
      .setDesc("Encrypts the bundled recovery key (and unlocks your saved owner credential).")
      .addText((t) => {
        t.inputEl.type = "password";
        t.onChange((v) => { passphrase = v; });
      });

    if (!hasOwner) {
      new Setting(contentEl)
        .setName("Owner credential")
        .setDesc("Required to mint a single-use device invitation.")
        .addText((t) => {
          t.inputEl.type = "password";
          t.setPlaceholder("Paste owner credential").onChange((v) => { oneTimeOwner = v; });
        });
    }

    new Setting(contentEl)
      .setName("Pre-select current vault")
      .setDesc(`Target "${this.#plugin.profileInfo?.vaultName ?? ""}" directly on the new device.`)
      .addToggle((t) => t.setValue(targetCurrentVault).onChange((v) => { targetCurrentVault = v; }));

    contentEl.appendChild(errorEl);

    const footer = contentEl.createDiv({ cls: "modal-button-container" });
    footer.createEl("button", { text: "Cancel" }).addEventListener("click", () => this.close());
    footer.createEl("button", { text: "Generate QR & code", cls: "mod-cta" }).addEventListener("click", () => {
      errorEl.textContent = "";
      void this.#plugin.createPairingCode(passphrase, targetCurrentVault, hasOwner ? undefined : oneTimeOwner).then((res) => {
        const label = targetCurrentVault ? `vault "${this.#plugin.profileInfo?.vaultName ?? ""}"` : "auto-match vault";
        this.close();
        new PairingModal(this.app, res.pairingCode, res.expiresAtMs, label).open();
      }, (error: unknown) => { errorEl.textContent = formatError(error); });
    });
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
