import { App, Modal, Notice, Setting } from "obsidian";
import type { Device } from "../../protocol/v1.ts";
import type CloudSyncPlugin from "../main.ts";
import type { DecryptedVaultChoice, PendingVaultBind } from "../types.ts";
import { formatBytes, formatError, formatRelative, renderQrSvg } from "./shared.ts";

export class UnlockModal extends Modal {
  readonly #plugin: CloudSyncPlugin;
  readonly #onUnlocked: (() => void) | undefined;

  constructor(app: App, plugin: CloudSyncPlugin, onUnlocked?: () => void) {
    super(app);
    this.#plugin = plugin;
    this.#onUnlocked = onUnlocked;
  }

  onOpen(): void {
    this.setTitle("Unlock CloudSync");
    const { contentEl } = this;
    contentEl.empty();

    const info = this.#plugin.profileInfo;
    if (info) {
      contentEl.createEl("p", {
        cls: "setting-item-description",
        text: `${info.vaultName} (${info.deviceName}) on ${info.origin}`,
      });
    }

    let passphrase = "";
    let remember = this.#plugin.stayUnlockedEnabled;
    const errorEl = contentEl.createEl("p", { cls: "cs-error" });

    const submit = async () => {
      errorEl.textContent = "";
      try {
        await this.#plugin.unlock(passphrase, remember);
        new Notice("CloudSync unlocked");
        this.close();
        this.#onUnlocked?.();
      } catch (error) {
        errorEl.textContent = formatError(error);
      }
    };

    new Setting(contentEl).setName("Passphrase").addText((text) => {
      text.inputEl.type = "password";
      text.setPlaceholder("Enter your passphrase").onChange((v) => { passphrase = v; });
      text.inputEl.addEventListener("keydown", (event) => {
        if (event.key === "Enter") { event.preventDefault(); void submit(); }
      });
      setTimeout(() => text.inputEl.focus(), 10);
    });

    new Setting(contentEl)
      .setName("Stay unlocked on this device")
      .setDesc(this.#plugin.osKeychainAvailable
        ? "Stores the unlocked key in your OS keychain."
        : "Stores the unlocked key in device-local app storage outside your vault.")
      .addToggle((toggle) => toggle.setValue(remember).onChange((v) => { remember = v; }));

    contentEl.appendChild(errorEl);

    const footer = contentEl.createDiv({ cls: "modal-button-container" });
    footer.createEl("button", { text: "Cancel" }).addEventListener("click", () => this.close());
    footer.createEl("button", { text: "Unlock", cls: "mod-cta" }).addEventListener("click", () => { void submit(); });
  }
}

export class VaultBindModal extends Modal {
  readonly #pending: PendingVaultBind;
  readonly #onDone: () => void;
  #settled = false;

  constructor(app: App, pending: PendingVaultBind, onDone: () => void) {
    super(app);
    this.#pending = pending;
    this.#onDone = onDone;
  }

  onOpen(): void {
    this.setTitle("Choose remote vault");
    const { contentEl } = this;
    contentEl.empty();

    const target = this.#pending.preferredVault ?? this.#pending.matchedVault;
    const errorEl = contentEl.createEl("p", { cls: "cs-error" });
    let busy = false;

    const run = async (choice: { kind: "existing"; vaultId: string; name: string } | { kind: "create"; name: string }) => {
      if (busy) return;
      busy = true;
      errorEl.textContent = "";
      try {
        await this.#pending.confirm(choice);
        this.#settled = true;
        new Notice(`Connected to "${choice.name}"`);
        this.close();
        this.#onDone();
      } catch (error) {
        busy = false;
        errorEl.textContent = formatError(error);
      }
    };

    if (target) {
      const label = target.name ?? `Primary vault (${target.vaultId.slice(0, 8)})`;
      new Setting(contentEl)
        .setName(this.#pending.preferredVault ? `Connect to "${label}"` : `Matched remote vault "${label}"`)
        .setDesc(`Local vault "${this.#pending.localVaultName}" will sync with this remote vault (rev ${target.revision}, ${formatBytes(target.blobBytes)}).`)
        .addButton((btn) => btn.setButtonText("Connect").setCta().onClick(() => {
          void run({ kind: "existing", vaultId: target.vaultId, name: target.name ?? this.#pending.localVaultName });
        }));
    } else {
      new Setting(contentEl)
        .setName(`Create remote vault "${this.#pending.localVaultName}"`)
        .setDesc("No remote vault with this name exists yet. Create a new isolated remote vault.")
        .addButton((btn) => btn.setButtonText("Create").setCta().onClick(() => {
          void run({ kind: "create", name: this.#pending.localVaultName });
        }));
    }

    if (this.#pending.vaults.length > 0) {
      new Setting(contentEl).setName("Existing remote vaults").setHeading();
      for (const vault of this.#pending.vaults) {
        this.#renderVaultRow(contentEl, vault, (chosen) => {
          void run({ kind: "existing", vaultId: chosen.vaultId, name: chosen.name ?? this.#pending.localVaultName });
        });
      }
    }

    if (target) {
      new Setting(contentEl).setName("Create a separate remote vault").setHeading();
      let customName = this.#pending.localVaultName;
      new Setting(contentEl)
        .setName("New vault name")
        .addText((text) => text.setValue(customName).onChange((v) => { customName = v; }))
        .addButton((btn) => btn.setButtonText("Create").onClick(() => {
          void run({ kind: "create", name: customName.trim() || this.#pending.localVaultName });
        }));
    }

    contentEl.appendChild(errorEl);
  }

  #renderVaultRow(parent: HTMLElement, vault: DecryptedVaultChoice, onPick: (v: DecryptedVaultChoice) => void): void {
    const label = vault.name ?? `Vault ${vault.vaultId.slice(0, 8)}`;
    const desc = `${vault.isPrimary ? "Primary · " : ""}Rev ${vault.revision} · ${formatBytes(vault.blobBytes)} · ID ${vault.vaultId.slice(0, 8)}`;
    new Setting(parent)
      .setName(label)
      .setDesc(desc)
      .addButton((btn) => btn.setButtonText("Link").onClick(() => onPick(vault)));
  }

  onClose(): void {
    if (!this.#settled) this.#pending.cancel();
  }
}

export class EnableAccountModal extends Modal {
  readonly #plugin: CloudSyncPlugin;
  readonly #onDone: () => void;

  constructor(app: App, plugin: CloudSyncPlugin, onDone: () => void) {
    super(app);
    this.#plugin = plugin;
    this.#onDone = onDone;
  }

  onOpen(): void {
    this.setTitle("Enable Password & 2FA Login");
    const { contentEl } = this;
    contentEl.empty();

    contentEl.createEl("p", {
      cls: "setting-item-description",
      text: "Sign in on future devices with just your password and optional 2FA. Your vault key stays end-to-end encrypted.",
    });

    let password = "";
    let confirmPass = "";
    const errorEl = contentEl.createEl("p", { cls: "cs-error" });

    new Setting(contentEl)
      .setName("Account password")
      .setDesc("Minimum 12 characters.")
      .addText((t) => {
        t.inputEl.type = "password";
        t.setPlaceholder("Choose a strong password").onChange((v) => { password = v; });
      });

    new Setting(contentEl)
      .setName("Confirm password")
      .addText((t) => {
        t.inputEl.type = "password";
        t.setPlaceholder("Re-enter password").onChange((v) => { confirmPass = v; });
      });

    contentEl.appendChild(errorEl);

    const footer = contentEl.createDiv({ cls: "modal-button-container" });
    footer.createEl("button", { text: "Cancel" }).addEventListener("click", () => this.close());
    footer.createEl("button", { text: "Enable login", cls: "mod-cta" }).addEventListener("click", () => {
      errorEl.textContent = "";
      if (password !== confirmPass) {
        errorEl.textContent = "Passwords do not match.";
        return;
      }
      void this.#plugin.setupAccountLogin(password).then(({ recoveryCode }) => {
        this.close();
        new RecoveryCodeModal(this.app, this.#plugin, recoveryCode, true, this.#onDone).open();
      }, (error: unknown) => { errorEl.textContent = formatError(error); });
    });
  }
}

export class ChangePasswordModal extends Modal {
  readonly #plugin: CloudSyncPlugin;
  readonly #totpRequired: boolean;
  readonly #onDone: () => void;

  constructor(app: App, plugin: CloudSyncPlugin, totpRequired: boolean, onDone: () => void) {
    super(app);
    this.#plugin = plugin;
    this.#totpRequired = totpRequired;
    this.#onDone = onDone;
  }

  onOpen(): void {
    this.setTitle("Change account password");
    const { contentEl } = this;
    contentEl.empty();

    contentEl.createEl("p", {
      cls: "setting-item-description",
      text: "Changes your account password directly from this unlocked device without needing your old password or recovery code.",
    });

    let newPass = "";
    let confirmPass = "";
    let totpCode = "";
    let regenRecovery = false;
    const errorEl = contentEl.createEl("p", { cls: "cs-error" });

    new Setting(contentEl)
      .setName("New password")
      .setDesc("Minimum 12 characters.")
      .addText((t) => {
        t.inputEl.type = "password";
        t.setPlaceholder("Enter new password").onChange((v) => { newPass = v; });
      });

    new Setting(contentEl)
      .setName("Confirm new password")
      .addText((t) => {
        t.inputEl.type = "password";
        t.setPlaceholder("Re-enter new password").onChange((v) => { confirmPass = v; });
      });

    if (this.#totpRequired) {
      new Setting(contentEl)
        .setName("6-digit 2FA code")
        .addText((t) => t.setPlaceholder("123456").onChange((v) => { totpCode = v; }));
    }

    new Setting(contentEl)
      .setName("Regenerate emergency recovery code")
      .setDesc("Replaces your previous emergency recovery code with a new one.")
      .addToggle((t) => t.setValue(regenRecovery).onChange((v) => { regenRecovery = v; }));

    contentEl.appendChild(errorEl);

    const footer = contentEl.createDiv({ cls: "modal-button-container" });
    footer.createEl("button", { text: "Cancel" }).addEventListener("click", () => this.close());
    footer.createEl("button", { text: "Update password", cls: "mod-cta" }).addEventListener("click", () => {
      errorEl.textContent = "";
      if (newPass !== confirmPass) {
        errorEl.textContent = "Passwords do not match.";
        return;
      }
      void this.#plugin.changeAccountPassword(newPass, totpCode || undefined, regenRecovery).then((res) => {
        new Notice("Account password updated");
        this.close();
        if (res.recoveryCode) {
          new RecoveryCodeModal(this.app, this.#plugin, res.recoveryCode, false, this.#onDone).open();
        } else {
          this.#onDone();
        }
      }, (error: unknown) => { errorEl.textContent = formatError(error); });
    });
  }
}

export class DisableTotpModal extends Modal {
  readonly #plugin: CloudSyncPlugin;
  readonly #onDone: () => void;

  constructor(app: App, plugin: CloudSyncPlugin, onDone: () => void) {
    super(app);
    this.#plugin = plugin;
    this.#onDone = onDone;
  }

  onOpen(): void {
    this.setTitle("Disable two-factor authentication");
    const { contentEl } = this;
    contentEl.empty();

    let password = "";
    let code = "";
    const errorEl = contentEl.createEl("p", { cls: "cs-error" });

    new Setting(contentEl)
      .setName("Account password")
      .addText((t) => {
        t.inputEl.type = "password";
        t.onChange((v) => { password = v; });
      });

    new Setting(contentEl)
      .setName("6-digit 2FA code")
      .addText((t) => t.setPlaceholder("123456").onChange((v) => { code = v; }));

    contentEl.appendChild(errorEl);

    const footer = contentEl.createDiv({ cls: "modal-button-container" });
    footer.createEl("button", { text: "Cancel" }).addEventListener("click", () => this.close());
    footer.createEl("button", { text: "Disable 2FA", cls: "mod-warning" }).addEventListener("click", () => {
      errorEl.textContent = "";
      void this.#plugin.disableTotp(password, code).then(() => {
        new Notice("2FA disabled");
        this.close();
        this.#onDone();
      }, (error: unknown) => { errorEl.textContent = formatError(error); });
    });
  }
}

export class DevicesModal extends Modal {
  readonly #plugin: CloudSyncPlugin;
  readonly #accountConfigured: boolean;
  readonly #totpRequired: boolean;

  constructor(app: App, plugin: CloudSyncPlugin, accountConfigured: boolean, totpRequired: boolean) {
    super(app);
    this.#plugin = plugin;
    this.#accountConfigured = accountConfigured;
    this.#totpRequired = totpRequired;
  }

  onOpen(): void {
    this.setTitle("Connected devices");
    const { contentEl } = this;
    contentEl.empty();

    let password = "";
    let totpCode = "";
    let oneTimeOwner = "";
    const errorEl = contentEl.createEl("p", { cls: "cs-error" });
    const listEl = contentEl.createDiv();

    const useAccountAuth = this.#accountConfigured;
    const hasOwner = this.#plugin.hasOwnerCredential;

    if (useAccountAuth) {
      new Setting(contentEl)
        .setName("Account password")
        .addText((t) => {
          t.inputEl.type = "password";
          t.setPlaceholder("Enter your account password").onChange((v) => { password = v; });
        });
      if (this.#totpRequired) {
        new Setting(contentEl)
          .setName("6-digit 2FA code")
          .addText((t) => t.setPlaceholder("123456").onChange((v) => { totpCode = v; }));
      }
    } else {
      if (hasOwner) {
        new Setting(contentEl)
          .setName("Passphrase")
          .setDesc("Unlocks your saved owner credential.")
          .addText((t) => {
            t.inputEl.type = "password";
            t.onChange((v) => { password = v; });
          });
      } else {
        new Setting(contentEl)
          .setName("Owner credential")
          .addText((t) => {
            t.inputEl.type = "password";
            t.setPlaceholder("Paste owner credential").onChange((v) => { oneTimeOwner = v; });
          });
      }
    }

    const renderList = (devices: Device[]) => {
      listEl.empty();
      new Setting(listEl).setName("Enrolled devices").setHeading();
      const myId = this.#plugin.profileInfo?.deviceId;
      for (const device of devices) {
        const isMe = device.deviceId === myId;
        const isRevoked = device.revokedAtMs !== null;
        const title = `${device.deviceName ?? "Unnamed device"}${isMe ? " (this device)" : ""}${isRevoked ? " [Revoked]" : ""}`;
        const desc = `ID ${device.deviceId.slice(0, 8)} · Enrolled ${new Date(device.enrolledAtMs).toLocaleDateString()} · Last seen ${formatRelative(device.lastSeenAtMs)}`;
        const row = new Setting(listEl).setName(title).setDesc(desc);
        if (!isRevoked) {
          let armed = false;
          row.addButton((btn) => btn.setButtonText("Revoke").setWarning().onClick(() => {
            if (!armed) {
              armed = true;
              btn.setButtonText("Confirm revoke");
              return;
            }
            const revokePromise = useAccountAuth
              ? this.#plugin.revokeDeviceWithPassword(device.deviceId, password, totpCode || undefined)
              : this.#plugin.revokeConnectedDevice(device.deviceId, password, hasOwner ? undefined : oneTimeOwner);
            void revokePromise.then(() => {
              new Notice(`Revoked ${device.deviceName ?? device.deviceId.slice(0, 8)}`);
              void load();
            }, (error: unknown) => { errorEl.textContent = formatError(error); });
          }));
        }
      }
    };

    const load = async () => {
      errorEl.textContent = "";
      try {
        const devices = useAccountAuth
          ? await this.#plugin.listDevicesWithPassword(password, totpCode || undefined)
          : await this.#plugin.listConnectedDevices(password, hasOwner ? undefined : oneTimeOwner);
        renderList(devices);
      } catch (error) {
        errorEl.textContent = formatError(error);
      }
    };

    new Setting(contentEl).addButton((btn) => btn.setButtonText("Load devices").setCta().onClick(() => { void load(); }));
    contentEl.appendChild(errorEl);
    contentEl.appendChild(listEl);
  }
}

export class TotpSetupModal extends Modal {
  readonly #plugin: CloudSyncPlugin;
  readonly #onEnabled: () => void;

  constructor(app: App, plugin: CloudSyncPlugin, onEnabled: () => void) {
    super(app);
    this.#plugin = plugin;
    this.#onEnabled = onEnabled;
  }

  onOpen(): void {
    this.setTitle("Set up two-factor authentication");
    void this.#render();
  }

  async #render(): Promise<void> {
    const { contentEl } = this;
    contentEl.empty();
    contentEl.createEl("p", { cls: "setting-item-description", text: "Generating 2FA secret..." });

    try {
      const { secret, uri } = await this.#plugin.beginTotpSetup();
      contentEl.empty();
      contentEl.createEl("p", {
        cls: "setting-item-description",
        text: "Scan this QR code with Google Authenticator, Ente Auth, 1Password, or Bitwarden, then enter the 6-digit code.",
      });

      const qrWrap = contentEl.createDiv({ cls: "cs-qr-wrap" });
      renderQrSvg(qrWrap, uri);

      contentEl.createEl("pre", { cls: "cs-code", text: secret });

      let code = "";
      const errorEl = contentEl.createEl("p", { cls: "cs-error" });

      const verify = async () => {
        errorEl.textContent = "";
        try {
          await this.#plugin.confirmTotpSetup(code);
          new Notice("2FA enabled");
          this.close();
          this.#onEnabled();
        } catch (error) {
          errorEl.textContent = formatError(error);
        }
      };

      new Setting(contentEl).setName("6-digit verification code").addText((t) => {
        t.setPlaceholder("123456").onChange((v) => { code = v; });
        t.inputEl.addEventListener("keydown", (event) => {
          if (event.key === "Enter") { event.preventDefault(); void verify(); }
        });
      });

      contentEl.appendChild(errorEl);

      const footer = contentEl.createDiv({ cls: "modal-button-container" });
      footer.createEl("button", { text: "Cancel" }).addEventListener("click", () => this.close());
      footer.createEl("button", { text: "Enable 2FA", cls: "mod-cta" }).addEventListener("click", () => { void verify(); });
    } catch (error) {
      contentEl.empty();
      contentEl.createEl("p", { cls: "cs-error", text: formatError(error) });
    }
  }
}

export class RecoveryCodeModal extends Modal {
  readonly #plugin: CloudSyncPlugin;
  readonly #recoveryCode: string;
  readonly #offerTotp: boolean;
  readonly #onDone: () => void;

  constructor(app: App, plugin: CloudSyncPlugin, recoveryCode: string, offerTotp: boolean, onDone: () => void) {
    super(app);
    this.#plugin = plugin;
    this.#recoveryCode = recoveryCode;
    this.#offerTotp = offerTotp;
    this.#onDone = onDone;
  }

  onOpen(): void {
    this.setTitle("Save your emergency recovery code");
    const { contentEl } = this;
    contentEl.empty();

    contentEl.createEl("p", {
      cls: "setting-item-description",
      text: "You do not need this code for everyday logins. Save it once in your password manager in case you forget your password and lose all logged-in devices.",
    });

    contentEl.createEl("pre", { cls: "cs-recovery-code", text: this.#recoveryCode });

    const footer = contentEl.createDiv({ cls: "modal-button-container" });
    footer.createEl("button", { text: "Copy code" }).addEventListener("click", () => {
      void navigator.clipboard?.writeText(this.#recoveryCode);
      new Notice("Recovery code copied");
    });

    if (this.#offerTotp) {
      footer.createEl("button", { text: "Set up 2FA now", cls: "mod-cta" }).addEventListener("click", () => {
        this.close();
        new TotpSetupModal(this.app, this.#plugin, this.#onDone).open();
      });
    } else {
      footer.createEl("button", { text: "Done", cls: "mod-cta" }).addEventListener("click", () => {
        this.close();
        this.#onDone();
      });
    }
  }
}

export class RecoverAccountModal extends Modal {
  readonly #plugin: CloudSyncPlugin;
  readonly #initialOrigin: string;
  readonly #initialUsername: string;
  readonly #onDone: () => void;

  constructor(app: App, plugin: CloudSyncPlugin, initialOrigin: string, initialUsername: string, onDone: () => void) {
    super(app);
    this.#plugin = plugin;
    this.#initialOrigin = initialOrigin;
    this.#initialUsername = initialUsername;
    this.#onDone = onDone;
  }

  onOpen(): void {
    this.setTitle("Recover account password");
    const { contentEl } = this;
    contentEl.empty();

    contentEl.createEl("p", {
      cls: "setting-item-description",
      text: "If you still have another unlocked PC or phone, open CloudSync settings on that device to change your password without a recovery code.",
    });

    let origin = this.#initialOrigin;
    let username = this.#initialUsername;
    let recoveryCode = "";
    let totpCode = "";
    let newPassword = "";
    let deviceName = this.#plugin.defaultDeviceName;
    let stayUnlocked = true;
    const errorEl = contentEl.createEl("p", { cls: "cs-error" });

    new Setting(contentEl).setName("Service URL").addText((t) => t.setPlaceholder("https://sync.example.com").setValue(origin).onChange((v) => { origin = v; }));
    new Setting(contentEl)
      .setName("Username")
      .setDesc("Leave blank for a single-user server.")
      .addText((t) => t.setPlaceholder("alice").setValue(username).onChange((v) => { username = v; }));
    new Setting(contentEl)
      .setName("Emergency recovery code")
      .setDesc("24-character code saved when enabling account login.")
      .addText((t) => t.setPlaceholder("ABCD-EFGH-JKLM-NPQR-STUV-WXYZ").onChange((v) => { recoveryCode = v; }));
    new Setting(contentEl)
      .setName("6-digit 2FA code (if enabled)")
      .addText((t) => t.setPlaceholder("123456").onChange((v) => { totpCode = v; }));
    new Setting(contentEl)
      .setName("New account password")
      .setDesc("Minimum 12 characters.")
      .addText((t) => {
        t.inputEl.type = "password";
        t.onChange((v) => { newPassword = v; });
      });
    new Setting(contentEl).setName("Device name").addText((t) => t.setValue(deviceName).onChange((v) => { deviceName = v; }));
    new Setting(contentEl).setName("Stay unlocked on this device").addToggle((t) => t.setValue(stayUnlocked).onChange((v) => { stayUnlocked = v; }));

    contentEl.appendChild(errorEl);

    const footer = contentEl.createDiv({ cls: "modal-button-container" });
    footer.createEl("button", { text: "Cancel" }).addEventListener("click", () => this.close());
    footer.createEl("button", { text: "Reset password & sign in", cls: "mod-cta" }).addEventListener("click", () => {
      errorEl.textContent = "";
      void this.#plugin.recoverAccountAndBind({
        origin,
        ...(username.trim() ? { username: username.trim() } : {}),
        recoveryCode,
        newPassword,
        ...(totpCode.trim() ? { totpCode: totpCode.trim() } : {}),
        deviceName,
        stayUnlocked,
      }).then((pending) => {
        this.close();
        new VaultBindModal(this.app, pending, this.#onDone).open();
      }, (error: unknown) => { errorEl.textContent = formatError(error); });
    });
  }
}
