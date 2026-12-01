import { App, Modal, Notice, Setting } from "obsidian";
import type CloudSyncPlugin from "../main.ts";
import { formatBytes, formatError } from "./shared.ts";

const quotaPresetsBytes: { label: string; bytes: number }[] = [
  { label: "500 MB", bytes: 500 * 1024 * 1024 },
  { label: "1 GB", bytes: 1024 * 1024 * 1024 },
  { label: "2 GB", bytes: 2 * 1024 * 1024 * 1024 },
  { label: "5 GB", bytes: 5 * 1024 * 1024 * 1024 },
  { label: "10 GB", bytes: 10 * 1024 * 1024 * 1024 },
];

export class ServerAdminModal extends Modal {
  readonly #plugin: CloudSyncPlugin;
  readonly #onChanged: (() => void) | undefined;

  constructor(app: App, plugin: CloudSyncPlugin, onChanged?: () => void) {
    super(app);
    this.#plugin = plugin;
    this.#onChanged = onChanged;
  }

  onOpen(): void {
    this.setTitle("Server admin (Users & invites)");
    const { contentEl } = this;
    contentEl.empty();

    const hasOwner = this.#plugin.hasOwnerCredential;
    let passphrase = "";
    let oneTimeOwner = "";
    let unlocked = false;
    let selectedQuota = quotaPresetsBytes[1]!.bytes;
    let claimName = "";
    const errorEl = contentEl.createEl("p", { cls: "cs-error" });
    const bodyEl = contentEl.createDiv();

    const renderUsersAndTools = async () => {
      errorEl.textContent = "";
      try {
        const users = await this.#plugin.adminListUsers(passphrase, hasOwner ? undefined : oneTimeOwner);
        unlocked = true;
        bodyEl.empty();

        if (!users.some((u) => u.isPrimary)) {
          new Setting(bodyEl).setName("Admin username").setHeading();
          new Setting(bodyEl)
            .setName("Claim username for this primary account")
            .setDesc("Lets you log in with a username on new devices while keeping existing devices working.")
            .addText((t) => t.setPlaceholder("admin-handle").setValue(claimName).onChange((v) => { claimName = v; }));
          new Setting(bodyEl).addButton((btn) => btn.setButtonText("Claim username").setCta().onClick(() => {
            errorEl.textContent = "";
            void this.#plugin.adminClaimUsername(passphrase, claimName, hasOwner ? undefined : oneTimeOwner).then(() => {
              new Notice(`Username @${claimName.trim().toLowerCase()} claimed`);
              this.#onChanged?.();
              void renderUsersAndTools();
            }, (e: unknown) => { errorEl.textContent = formatError(e); });
          }));
        }

        new Setting(bodyEl).setName("Invite a new user").setHeading();
        const inviteOutputEl = bodyEl.createDiv();
        new Setting(bodyEl)
          .setName("Default storage quota")
          .setDesc("Maximum encrypted vault storage allowed for this invited user.")
          .addDropdown((d) => {
            for (const preset of quotaPresetsBytes) d.addOption(String(preset.bytes), preset.label);
            d.setValue(String(selectedQuota)).onChange((v) => { selectedQuota = Number(v); });
          });
        new Setting(bodyEl).addButton((btn) => btn.setButtonText("Generate single-use invite").setCta().onClick(() => {
          errorEl.textContent = "";
          void this.#plugin.adminCreateUserInvite(passphrase, selectedQuota, 72, hasOwner ? undefined : oneTimeOwner).then((res) => {
            inviteOutputEl.empty();
            inviteOutputEl.createEl("p", {
              cls: "setting-item-description",
              text: `Expires ${new Date(res.expiresAtMs).toLocaleString()} · Quota ${formatBytes(res.quotaBytes)}`,
            });
            inviteOutputEl.createEl("pre", { cls: "cs-code", text: res.inviteCode });
            new Setting(inviteOutputEl).addButton((copyBtn) => copyBtn.setButtonText("Copy invite code").onClick(() => {
              void navigator.clipboard?.writeText(res.inviteCode);
              new Notice("Invite code copied");
            }));
          }, (e: unknown) => { errorEl.textContent = formatError(e); });
        }));

        new Setting(bodyEl).setName(`Hosted users (${users.length})`).setHeading();
        if (users.length === 0) {
          bodyEl.createEl("p", { cls: "setting-item-description", text: "No usernames registered yet. Generate an invite or claim your admin username above." });
        } else {
          for (const user of users) {
            const label = `@${user.username}${user.isPrimary ? " (Primary)" : ""}`;
            const statusText = user.disabledAtMs !== null ? "Disabled" : "Active";
            const desc = `${statusText} · ${formatBytes(user.usedBytes)} / ${formatBytes(user.quotaBytes)} · ${user.vaultCount} ${user.vaultCount === 1 ? "vault" : "vaults"}`;
            const row = new Setting(bodyEl).setName(label).setDesc(desc);
            row.addDropdown((d) => {
              let hasCurrent = false;
              for (const preset of quotaPresetsBytes) {
                d.addOption(String(preset.bytes), preset.label);
                if (preset.bytes === user.quotaBytes) hasCurrent = true;
              }
              if (!hasCurrent) d.addOption(String(user.quotaBytes), formatBytes(user.quotaBytes));
              d.setValue(String(user.quotaBytes)).onChange((v) => {
                const nextQuota = Number(v);
                void this.#plugin.adminUpdateUser(passphrase, user.username, { quotaBytes: nextQuota }, hasOwner ? undefined : oneTimeOwner).then(() => {
                  new Notice(`Updated quota for @${user.username}`);
                  void renderUsersAndTools();
                }, (e: unknown) => { errorEl.textContent = formatError(e); });
              });
            });
            if (!user.isPrimary) {
              const disabled = user.disabledAtMs !== null;
              row.addButton((btn) => {
                btn.setButtonText(disabled ? "Enable" : "Disable");
                if (!disabled) btn.setWarning();
                btn.onClick(() => {
                  void this.#plugin.adminUpdateUser(passphrase, user.username, { disabled: !disabled }, hasOwner ? undefined : oneTimeOwner).then(() => {
                    new Notice(disabled ? `Enabled @${user.username}` : `Disabled @${user.username}`);
                    void renderUsersAndTools();
                  }, (e: unknown) => { errorEl.textContent = formatError(e); });
                });
              });
            }
          }
        }
      } catch (error) {
        if (!unlocked) errorEl.textContent = formatError(error);
        else new Notice(formatError(error));
      }
    };

    if (hasOwner) {
      new Setting(contentEl)
        .setName("Passphrase")
        .setDesc("Unlocks your saved owner credential to manage server users and invites.")
        .addText((t) => {
          t.inputEl.type = "password";
          t.onChange((v) => { passphrase = v; });
        });
    } else {
      new Setting(contentEl)
        .setName("Owner credential")
        .setDesc("Root server owner credential provisioned on initial setup.")
        .addText((t) => {
          t.inputEl.type = "password";
          t.setPlaceholder("Paste owner credential").onChange((v) => { oneTimeOwner = v; });
        });
    }

    new Setting(contentEl).addButton((btn) => btn.setButtonText("Load users & admin tools").setCta().onClick(() => {
      void renderUsersAndTools();
    }));

    contentEl.appendChild(errorEl);
    contentEl.appendChild(bodyEl);
  }
}
