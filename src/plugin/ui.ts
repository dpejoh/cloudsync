import { App, Notice, PluginSettingTab, Setting, SettingGroup } from "obsidian";
import type CloudSyncPlugin from "./main.ts";
import {
  ChangePasswordModal, DevicesModal, DisableTotpModal, EnableAccountModal,
  RecoverAccountModal, RecoveryCodeModal, TotpSetupModal, VaultBindModal,
} from "./modals/account.ts";
import { ServerAdminModal } from "./modals/admin.ts";
import {
  DeletedFilesModal, ExcludedFoldersModal, IssuesModal, SyncLogModal, VaultHealthModal, VersionsModal,
} from "./modals/history.ts";
import {
  DisconnectModal, ExportKitModal, GeneratePairingModal, OwnerCredentialModal,
} from "./modals/pairing.ts";
import { formatBytes, formatError } from "./modals/shared.ts";

interface GroupBuilder {
  addSetting(cb: (setting: Setting) => void): GroupBuilder;
}

function createSection(containerEl: HTMLElement, heading: string): GroupBuilder {
  if (typeof SettingGroup === "function") {
    const group = new SettingGroup(containerEl).setHeading(heading);
    const builder: GroupBuilder = {
      addSetting(cb) {
        group.addSetting(cb);
        return builder;
      },
    };
    return builder;
  }
  new Setting(containerEl).setName(heading).setHeading();
  const builder: GroupBuilder = {
    addSetting(cb) {
      cb(new Setting(containerEl));
      return builder;
    },
  };
  return builder;
}

export class CloudSyncSettings extends PluginSettingTab {
  readonly #plugin: CloudSyncPlugin;
  #unsubscribe: (() => void) | undefined;

  constructor(app: App, plugin: CloudSyncPlugin) {
    super(app, plugin);
    this.#plugin = plugin;
  }

  hide(): void {
    this.#unsubscribe?.();
    this.#unsubscribe = undefined;
  }

  display(): void {
    this.#unsubscribe?.();
    const { containerEl } = this;
    containerEl.empty();

    if (this.#plugin.invalidProfile) {
      this.#renderInvalidProfile(containerEl);
      return;
    }
    if (!this.#plugin.connected) {
      this.#renderSetup(containerEl);
      return;
    }
    if (this.#plugin.scopeMismatch) {
      this.#renderScopeMismatch(containerEl);
      return;
    }
    if (!this.#plugin.unlocked) {
      this.#renderLocked(containerEl);
      return;
    }
    if (this.#plugin.pendingBootstrap) {
      this.#renderPendingBootstrap(containerEl);
      return;
    }

    this.#renderUnlocked(containerEl);
  }

  #renderInvalidProfile(containerEl: HTMLElement): void {
    createSection(containerEl, "CloudSync")
      .addSetting((s) => {
        s.setName("Unreadable device profile")
          .setDesc("CloudSync paused rather than overwriting your stored device profile.")
          .addButton((btn) => btn.setButtonText("Reset profile").setWarning().onClick(() => {
            new DisconnectModal(this.app, this.#plugin, () => this.display()).open();
          }));
      });
  }

  #renderSetup(containerEl: HTMLElement): void {
    let mode: "login" | "signup" | "pair" | "existing" | "new" = "login";
    let pairCode = "";
    let origin = "";
    let username = "";
    let invitation = "";
    let kit = "";
    let passphrase = "";
    let totpCode = "";
    let deviceName = this.#plugin.defaultDeviceName;
    let stayUnlocked = true;
    let ownerCredential = "";

    const body = containerEl.createDiv();

    const renderForm = () => {
      body.empty();
      const errorEl = body.createEl("p", { cls: "cs-error" });
      const group = createSection(body, "Connect to CloudSync");

      group.addSetting((s) => {
        s.setName("Connection method")
          .setDesc("Sign in with username/password, create an account with an invite, paste a pairing code, or set up a server.")
          .addDropdown((dd) => {
            dd.addOption("login", "Sign in (Password + 2FA)")
              .addOption("signup", "Create account (Invite code)")
              .addOption("pair", "1-click pairing code")
              .addOption("existing", "Recovery kit & invitation")
              .addOption("new", "First-time server setup")
              .setValue(mode)
              .onChange((v) => {
                mode = v as typeof mode;
                renderForm();
              });
          });
      });

      if (mode === "login") {
        group
          .addSetting((s) => s.setName("Service URL").setDesc("HTTPS origin of your VPS or Cloudflare Worker.")
            .addText((t) => t.setPlaceholder("https://sync.example.com").setValue(origin).onChange((v) => { origin = v; })))
          .addSetting((s) => s.setName("Username").setDesc("Account username on a multi-user server (leave blank for single-user).")
            .addText((t) => t.setPlaceholder("alice").setValue(username).onChange((v) => { username = v; })))
          .addSetting((s) => s.setName("Account password").setDesc("Decrypts your vault key locally. Never leaves this device.")
            .addText((t) => { t.inputEl.type = "password"; t.setValue(passphrase).onChange((v) => { passphrase = v; }); }))
          .addSetting((s) => s.setName("6-digit 2FA code").setDesc("Optional unless 2FA is enabled on your account.")
            .addText((t) => t.setPlaceholder("123456").setValue(totpCode).onChange((v) => { totpCode = v; })));
      } else if (mode === "signup") {
        group
          .addSetting((s) => s.setName("Service URL").setDesc("HTTPS origin of the CloudSync server.")
            .addText((t) => t.setPlaceholder("https://sync.example.com").setValue(origin).onChange((v) => { origin = v; })))
          .addSetting((s) => s.setName("Invite code").setDesc("Single-use account invite code from the server admin.")
            .addText((t) => t.setPlaceholder("Paste invite code").setValue(invitation).onChange((v) => { invitation = v; })))
          .addSetting((s) => s.setName("Username").setDesc("3-32 lowercase letters, digits, ., _, or -.")
            .addText((t) => t.setPlaceholder("alice").setValue(username).onChange((v) => { username = v; })))
          .addSetting((s) => s.setName("Account password").setDesc("Minimum 12 characters. Encrypts your vault end-to-end.")
            .addText((t) => { t.inputEl.type = "password"; t.setValue(passphrase).onChange((v) => { passphrase = v; }); }));
      } else if (mode === "pair") {
        group.addSetting((s) => s.setName("Pairing code").setDesc("Paste the cloudsync-pair-v1... code from your other device.")
          .addText((t) => t.setPlaceholder("cloudsync-pair-v1...").setValue(pairCode).onChange((v) => { pairCode = v; })));
      } else {
        group
          .addSetting((s) => s.setName("Service URL").setDesc("HTTPS origin of your VPS or Cloudflare Worker.")
            .addText((t) => t.setPlaceholder("https://sync.example.com").setValue(origin).onChange((v) => { origin = v; })))
          .addSetting((s) => s.setName("Enrollment invitation").setDesc("Single-use invitation token.")
            .addText((t) => t.setPlaceholder("Paste invitation token").setValue(invitation).onChange((v) => { invitation = v; })));
        if (mode === "existing") {
          group
            .addSetting((s) => s.setName("Username").setDesc("Account username on a multi-user server (leave blank for single-user).")
              .addText((t) => t.setPlaceholder("alice").setValue(username).onChange((v) => { username = v; })))
            .addSetting((s) => s.setName("Recovery kit").setDesc("Paste your cloudsync-recovery-v1... kit.")
              .addText((t) => t.setPlaceholder("cloudsync-recovery-v1...").setValue(kit).onChange((v) => { kit = v; })));
        }
      }

      group.addSetting((s) => s.setName("Device name").setDesc("Friendly name shown in your connected devices list.")
        .addText((t) => t.setValue(deviceName).onChange((v) => { deviceName = v; })));

      if (mode !== "login" && mode !== "signup") {
        group.addSetting((s) => s.setName("Passphrase")
          .setDesc(mode === "new" ? "Minimum 12 characters." : "Unlocks the recovery kit and this device.")
          .addText((t) => { t.inputEl.type = "password"; t.setValue(passphrase).onChange((v) => { passphrase = v; }); }));
      }

      group.addSetting((s) => s.setName("Stay unlocked on this device")
        .setDesc(this.#plugin.osKeychainAvailable
          ? "Uses your OS keychain to keep this vault unlocked across restarts."
          : "Stores the unlocked key in device-local app storage outside your vault.")
        .addToggle((t) => t.setValue(stayUnlocked).onChange((v) => { stayUnlocked = v; })));

      if (mode === "new") {
        group.addSetting((s) => s.setName("Owner credential (optional)")
          .setDesc("Save encrypted with your passphrase to pair future devices via QR from Obsidian.")
          .addText((t) => { t.inputEl.type = "password"; t.setValue(ownerCredential).onChange((v) => { ownerCredential = v; }); }));
      }

      group.addSetting((s) => {
        if (mode === "login") {
          s.addButton((btn) => btn.setButtonText("Forgot password?").onClick(() => {
            new RecoverAccountModal(this.app, this.#plugin, origin, username, () => this.display()).open();
          }));
        }
        const ctaLabel = mode === "login"
          ? "Sign in"
          : mode === "signup"
            ? "Create account"
            : mode === "new"
              ? "Create vault & enroll"
              : "Continue";
        s.addButton((btn) => btn.setButtonText(ctaLabel).setCta().onClick(() => {
          errorEl.textContent = "";
          if (mode === "login") {
            void this.#plugin.inspectLoginForBind({
              origin,
              ...(username.trim() ? { username: username.trim() } : {}),
              password: passphrase,
              ...(totpCode.trim() ? { totpCode: totpCode.trim() } : {}),
              deviceName,
              stayUnlocked,
            }).then((pending) => {
              new VaultBindModal(this.app, pending, () => this.display()).open();
            }, (error: unknown) => { errorEl.textContent = formatError(error); });
            return;
          }
          if (mode === "signup") {
            void this.#plugin.signupAndActivate({
              origin,
              inviteCode: invitation,
              username,
              password: passphrase,
              deviceName,
              stayUnlocked,
            }).then((res) => {
              new Notice(`Signed up! Storage quota: ${formatBytes(res.quotaBytes)}`);
              new RecoveryCodeModal(this.app, this.#plugin, res.recoveryCode, true, () => this.display()).open();
            }, (error: unknown) => { errorEl.textContent = formatError(error); });
            return;
          }
          if (mode === "new") {
            void this.#plugin.enroll({
              origin, invitation, passphrase, kit: null, deviceName, stayUnlocked, ownerCredential,
            }).then(() => {
              new Notice("Device enrolled. Save your recovery kit to start syncing.");
              this.display();
            }, (error: unknown) => { errorEl.textContent = formatError(error); });
            return;
          }
          try {
            let targetOrigin = origin;
            let targetInvitation = invitation;
            let targetKit = kit;
            let targetUsername = username.trim() || undefined;
            let preferredVaultId: string | undefined;
            if (mode === "pair") {
              const parsed = this.#plugin.parsePairingCode(pairCode);
              targetOrigin = parsed.origin;
              targetInvitation = parsed.invitation;
              targetKit = parsed.recoveryKit;
              preferredVaultId = parsed.vaultId;
              targetUsername = parsed.username;
            }
            void this.#plugin.inspectExistingForBind({
              origin: targetOrigin,
              invitation: targetInvitation,
              passphrase,
              kit: targetKit,
              deviceName,
              stayUnlocked,
              ...(targetUsername ? { username: targetUsername } : {}),
              ...(preferredVaultId ? { preferredVaultId } : {}),
            }).then((pending) => {
              new VaultBindModal(this.app, pending, () => this.display()).open();
            }, (error: unknown) => { errorEl.textContent = formatError(error); });
          } catch (error) {
            errorEl.textContent = formatError(error);
          }
        }));
      });

      body.appendChild(errorEl);
    };

    renderForm();
  }

  #renderScopeMismatch(containerEl: HTMLElement): void {
    let passphrase = "";
    const errorEl = containerEl.createEl("p", { cls: "cs-error" });
    createSection(containerEl, "Vault moved or renamed")
      .addSetting((s) => s.setName("Passphrase")
        .setDesc("Sync is paused because this vault folder moved. Re-enter your passphrase to rebind without losing your sync journal.")
        .addText((t) => { t.inputEl.type = "password"; t.onChange((v) => { passphrase = v; }); }))
      .addSetting((s) => s.addButton((btn) => btn.setButtonText("Update vault location").setCta().onClick(() => {
        errorEl.textContent = "";
        void this.#plugin.rebindLocalScope(passphrase).then(() => {
          new Notice("Vault location updated");
          this.display();
        }, (e: unknown) => { errorEl.textContent = formatError(e); });
      })))
      .addSetting((s) => s.setName("Disconnect device").addButton((btn) => btn.setButtonText("Disconnect").setWarning().onClick(() => {
        new DisconnectModal(this.app, this.#plugin, () => this.display()).open();
      })));
    containerEl.appendChild(errorEl);
  }

  #renderLocked(containerEl: HTMLElement): void {
    const info = this.#plugin.profileInfo!;
    let passphrase = "";
    let remember = this.#plugin.stayUnlockedEnabled;
    const errorEl = containerEl.createEl("p", { cls: "cs-error" });

    const submit = () => {
      errorEl.textContent = "";
      void this.#plugin.unlock(passphrase, remember).then(() => this.display(), (e: unknown) => { errorEl.textContent = formatError(e); });
    };

    createSection(containerEl, "CloudSync (Locked)")
      .addSetting((s) => s.setName("Remote vault").setDesc(`${info.vaultName} (${info.deviceName}) on ${info.origin}`))
      .addSetting((s) => s.setName("Passphrase").addText((t) => {
        t.inputEl.type = "password";
        t.setPlaceholder("Enter your passphrase").onChange((v) => { passphrase = v; });
        t.inputEl.addEventListener("keydown", (event) => {
          if (event.key === "Enter") { event.preventDefault(); submit(); }
        });
      }))
      .addSetting((s) => s.setName("Stay unlocked on this device")
        .setDesc(this.#plugin.osKeychainAvailable ? "Uses OS keychain." : "Uses device-local app storage outside your vault.")
        .addToggle((t) => t.setValue(remember).onChange((v) => { remember = v; })))
      .addSetting((s) => {
        s.addButton((btn) => btn.setButtonText("Disconnect").setWarning().onClick(() => {
          new DisconnectModal(this.app, this.#plugin, () => this.display()).open();
        }));
        s.addButton((btn) => btn.setButtonText("Unlock").setCta().onClick(submit));
      });
    containerEl.appendChild(errorEl);
  }

  #renderPendingBootstrap(containerEl: HTMLElement): void {
    const kit = this.#plugin.pendingRecoveryKit();
    const errorEl = containerEl.createEl("p", { cls: "cs-error" });

    const group = createSection(containerEl, "Confirm initial recovery kit");
    group.addSetting((s) => {
      s.setName("Universal recovery kit")
        .setDesc("Save this once in your password manager before starting sync.")
        .addButton((btn) => btn.setButtonText("Copy kit").onClick(() => {
          void navigator.clipboard?.writeText(kit);
          new Notice("Recovery kit copied");
        }));
    });
    containerEl.createEl("pre", { cls: "cs-code", text: kit });

    group.addSetting((s) => {
      if (this.#plugin.bootstrapConflict) {
        s.addButton((btn) => btn.setButtonText("Restart setup").setWarning().onClick(() => {
          void this.#plugin.restartSetup().then(() => this.display(), (e: unknown) => { errorEl.textContent = formatError(e); });
        }));
      }
      s.addButton((btn) => btn.setButtonText("I saved my recovery kit").setCta().onClick(() => {
        errorEl.textContent = "";
        void this.#plugin.confirmInitialKey().then(() => {
          new Notice("Vault key confirmed. Sync started.");
          this.display();
        }, (e: unknown) => { errorEl.textContent = formatError(e); this.display(); });
      }));
    });
    containerEl.appendChild(errorEl);
  }

  #renderUnlocked(containerEl: HTMLElement): void {
    const info = this.#plugin.profileInfo!;

    // 1. Sync (matches Obsidian Core Sync layout)
    let statusSetting!: Setting;
    let storageSetting!: Setting;
    const syncDesc = () => {
      const progress = this.#plugin.progress;
      const stateText = progress
        ? (progress.phase === "pulling" ? `Pulling ${progress.done}/${progress.total}` : `Uploading ${progress.done}`)
        : this.#plugin.status;
      const paceLabel = !this.#plugin.liveConnected
        ? ""
        : this.#plugin.effectivePace === "live"
          ? (this.#plugin.activePeerCount > 0 ? ` · Live (${this.#plugin.activePeerCount} ${this.#plugin.activePeerCount === 1 ? "peer" : "peers"})` : " · Live")
          : this.#plugin.effectivePace === "eco"
            ? " · Eco"
            : " · Quiet (Solo)";
      const userPrefix = info.username ? `@${info.username} · ` : "";
      return `${info.vaultName} · ${userPrefix}${stateText}${paceLabel}`;
    };

    createSection(containerEl, "Sync")
      .addSetting((s) => {
        statusSetting = s;
        s.setName("Remote vault")
          .setDesc(syncDesc())
          .addButton((btn) => btn.setButtonText("Sync now").setCta().onClick(() => {
            void this.#plugin.syncNow().then(() => {
              new Notice(`CloudSync · ${this.#plugin.status}`);
              statusSetting.setDesc(syncDesc());
            }, (e: unknown) => new Notice(formatError(e)));
          }));
      })
      .addSetting((s) => {
        storageSetting = s;
        s.setName("Storage & revision")
          .setDesc(`${info.origin} · Loading usage...`);
      })
      .addSetting((s) => s.setName("Sync pace")
        .setDesc("Auto switches to quiet 15s pacing when solo (ideal for Cloudflare Free & battery) and instant live sync when another device connects.")
        .addDropdown((d) => d
          .addOption("auto", "Auto (Adaptive)")
          .addOption("live", "Always live")
          .addOption("eco", "Eco (30s quiet, no cursors)")
          .setValue(this.#plugin.syncPace)
          .onChange((value) => {
            const pace = value === "live" || value === "eco" ? value : "auto";
            void this.#plugin.updateSyncSettings({ syncPace: pace }).then(() => {
              new Notice(`Sync pace set to ${pace === "auto" ? "Auto (Adaptive)" : pace === "live" ? "Always live" : "Eco"}`);
              statusSetting.setDesc(syncDesc());
            }, (e: unknown) => new Notice(formatError(e)));
          })))
      .addSetting((s) => s.setName("Live device cursors")
        .setDesc("Show end-to-end encrypted cursors when editing the same note on multiple devices.")
        .addToggle((t) => t.setValue(this.#plugin.liveCursorsEnabled).onChange((v) => {
          void this.#plugin.updateSyncSettings({ liveCursors: v }).then(() => {
            new Notice(v ? "Live cursors enabled" : "Live cursors disabled");
          }, (e: unknown) => new Notice(formatError(e)));
        })))
      .addSetting((s) => s.setName("Auto-merge non-overlapping edits")
        .setDesc("Automatically 3-way merge concurrent edits on different lines of a Markdown note.")
        .addToggle((t) => t.setValue(this.#plugin.autoMergeEnabled).onChange((v) => {
          void this.#plugin.updateSyncSettings({ autoMerge: v }).then(() => {
            new Notice(v ? "Auto-merge enabled" : "Auto-merge disabled");
          }, (e: unknown) => new Notice(formatError(e)));
        })))
      .addSetting((s) => s.setName("Version history")
        .setDesc("Browse, diff, and restore previous versions of your notes.")
        .addButton((btn) => btn.setButtonText("View").onClick(() => {
          const active = this.app.workspace.getActiveFile()?.path;
          new VersionsModal(this.app, this.#plugin, active).open();
        })))
      .addSetting((s) => s.setName("Deleted files")
        .setDesc("Preview and restore recently deleted files.")
        .addButton((btn) => btn.setButtonText("View").onClick(() => new DeletedFilesModal(this.app, this.#plugin).open())))
      .addSetting((s) => s.setName("Sync activity")
        .setDesc("Inspect recent sync events and copy redacted logs.")
        .addButton((btn) => btn.setButtonText("View").onClick(() => new SyncLogModal(this.app, this.#plugin).open())))
      .addSetting((s) => s.setName("Sync conflicts & issues")
        .setDesc("Resolve overlapping conflicts, held files, or missing local files.")
        .addButton((btn) => btn.setButtonText("View").onClick(() => new IssuesModal(this.app, this.#plugin).open())))
      .addSetting((s) => s.setName("Vault health check")
        .setDesc("Verify synced counts, revision parity, and run a full byte-verified rescan.")
        .addButton((btn) => btn.setButtonText("Check").onClick(() => new VaultHealthModal(this.app, this.#plugin).open())));

    void this.#plugin.getStorageSummary().then((summary) => {
      if (!storageSetting.settingEl.isConnected) return;
      if (!summary) {
        storageSetting.setDesc(`${info.origin} · Storage info unavailable (offline or paused)`);
        return;
      }
      storageSetting.setDesc(`Rev ${summary.revision} · ${formatBytes(summary.blobBytes)} of ${formatBytes(summary.quotaBytes)} used · ${info.origin}`);
    });

    this.#unsubscribe = this.#plugin.onStatusChange(() => {
      if (statusSetting.settingEl.isConnected) {
        statusSetting.setDesc(syncDesc());
      }
    });

    // 2. Account & Security (direct SettingGroup child of containerEl for native section spacing)
    let loginRow!: Setting;
    let totpRow!: Setting;
    let devicesRow!: Setting;
    let accountConfigured = false;
    let totpRequired = false;

    createSection(containerEl, "Account & Security")
      .addSetting((s) => {
        loginRow = s;
        s.setName("Account password").setDesc("Checking server status...");
      })
      .addSetting((s) => {
        totpRow = s;
        s.setName("Two-factor authentication (2FA)").setDesc("Checking server status...");
      })
      .addSetting((s) => {
        devicesRow = s;
        s.setName("Connected devices")
          .setDesc("View enrolled devices, last seen times, and revoke lost devices.")
          .addButton((btn) => btn.setButtonText("Manage").onClick(() => {
            new DevicesModal(this.app, this.#plugin, accountConfigured, totpRequired).open();
          }));
      })
      .addSetting((s) => s.setName("Stay unlocked on this device")
        .setDesc(this.#plugin.osKeychainAvailable
          ? "Stores your unlocked key in the OS keychain."
          : "Stores your unlocked key in device-local app storage outside your vault.")
        .addToggle((t) => t.setValue(this.#plugin.stayUnlockedEnabled).onChange((value) => {
          void this.#plugin.setStayUnlocked(value).then((mode) => {
            new Notice(mode === "off" ? "Stay unlocked disabled" : `Stay unlocked enabled (${mode})`);
          }, (e: unknown) => { new Notice(formatError(e)); this.display(); });
        })))
      .addSetting((s) => s.setName("Lock CloudSync")
        .setDesc("Clear unlocked keys from memory and require passphrase unlock.")
        .addButton((btn) => btn.setButtonText("Lock").onClick(() => {
          void this.#plugin.lock(true).then(() => this.display());
        })))
      .addSetting((s) => {
        let nextDeviceName = info.deviceName;
        s.setName("Device name")
          .setDesc("Friendly name for this device.")
          .addText((t) => t.setValue(nextDeviceName).onChange((v) => { nextDeviceName = v; }))
          .addExtraButton((b) => b.setIcon("check").setTooltip("Save device name").onClick(() => {
            void this.#plugin.updateSyncSettings({ deviceName: nextDeviceName }).then(() => {
              new Notice("Device name saved");
            }, (e: unknown) => new Notice(formatError(e)));
          }));
      })
      .addSetting((s) => {
        let nextVaultName = info.vaultName;
        s.setName("Remote vault name")
          .setDesc("Encrypted vault name used for 1-click auto-matching on new devices.")
          .addText((t) => t.setValue(nextVaultName).onChange((v) => { nextVaultName = v; }))
          .addExtraButton((b) => b.setIcon("check").setTooltip("Save vault name").onClick(() => {
            void this.#plugin.updateSyncSettings({ vaultName: nextVaultName }).then(() => {
              new Notice("Remote vault name updated");
              statusSetting.setDesc(syncDesc());
            }, (e: unknown) => new Notice(formatError(e)));
          }));
      })
      .addSetting((s) => s.setName("Universal recovery kit")
        .setDesc("Export an encrypted backup of your master vault key.")
        .addButton((btn) => btn.setButtonText("Export").onClick(() => {
          new ExportKitModal(this.app, this.#plugin).open();
        })));

    void devicesRow;
    void this.#plugin.getAccountParams().then((params) => {
      if (!loginRow.settingEl.isConnected) return;
      accountConfigured = params.configured;
      totpRequired = params.totpRequired;
      loginRow.clear();
      totpRow.clear();
      if (!params.configured) {
        loginRow
          .setName("Password & 2FA login")
          .setDesc("Sign in on new devices with just your password and optional 2FA instead of invitations.")
          .addButton((btn) => btn.setButtonText("Set up").setCta().onClick(() => {
            new EnableAccountModal(this.app, this.#plugin, () => this.display()).open();
          }));
        totpRow
          .setName("Two-factor authentication (2FA)")
          .setDesc("Enable password login first to set up an authenticator app.");
      } else {
        loginRow
          .setName("Account password")
          .setDesc("Password login is active. Change your password directly from this unlocked device.")
          .addButton((btn) => btn.setButtonText("Change").onClick(() => {
            new ChangePasswordModal(this.app, this.#plugin, params.totpRequired, () => this.display()).open();
          }));
        totpRow
          .setName("Two-factor authentication (2FA)")
          .setDesc(params.totpRequired
            ? "Enabled (Authenticator app). Required on new logins and password resets."
            : "Not enabled. Recommended to protect your account login.")
          .addButton((btn) => {
            if (params.totpRequired) {
              btn.setButtonText("Disable").setWarning().onClick(() => {
                new DisableTotpModal(this.app, this.#plugin, () => this.display()).open();
              });
            } else {
              btn.setButtonText("Set up").setCta().onClick(() => {
                new TotpSetupModal(this.app, this.#plugin, () => this.display()).open();
              });
            }
          });
      }
    }, () => {
      if (!loginRow.settingEl.isConnected) return;
      loginRow.setDesc("Could not reach server to check account status.");
      totpRow.setDesc("Could not reach server to check 2FA status.");
    });

    // 3. Selective Sync (exact Obsidian Core Sync structure)
    const filters = { ...info.filters };
    const saveFilters = () => {
      void this.#plugin.updateSyncSettings({ filters: { ...filters } }).then(() => {
        new Notice("Sync filters updated");
      }, (e: unknown) => new Notice(formatError(e)));
    };
    const excludedSummary = info.excludedFolders.length === 0
      ? "None"
      : info.excludedFolders.slice(0, 3).join(", ") + (info.excludedFolders.length > 3 ? ` (+${info.excludedFolders.length - 3} more)` : "");

    createSection(containerEl, "Selective sync")
      .addSetting((s) => s.setName("Excluded folders")
        .setDesc(`Excluded folders stay local and are never deleted remotely. Current: ${excludedSummary}`)
        .addButton((btn) => btn.setButtonText("Manage").onClick(() => {
          new ExcludedFoldersModal(this.app, this.#plugin, () => this.display()).open();
        })))
      .addSetting((s) => s.setName("Sync images")
        .setDesc("PNG, JPG, GIF, WebP, SVG, HEIC, AVIF on this device.")
        .addToggle((t) => t.setValue(filters.images).onChange((v) => { filters.images = v; saveFilters(); })))
      .addSetting((s) => s.setName("Sync PDFs")
        .setDesc("PDF documents on this device.")
        .addToggle((t) => t.setValue(filters.pdfs).onChange((v) => { filters.pdfs = v; saveFilters(); })))
      .addSetting((s) => s.setName("Sync audio")
        .setDesc("MP3, WAV, M4A, OGG, FLAC on this device.")
        .addToggle((t) => t.setValue(filters.audio).onChange((v) => { filters.audio = v; saveFilters(); })))
      .addSetting((s) => s.setName("Sync video")
        .setDesc("MP4, MOV, MKV, WebM on this device.")
        .addToggle((t) => t.setValue(filters.video).onChange((v) => { filters.video = v; saveFilters(); })))
      .addSetting((s) => s.setName("Max file size (MB)")
        .setDesc("Skip files larger than this limit on this device (1 to 32 MB).")
        .addSlider((slider) => {
          slider.setLimits(1, 32, 1).setValue(filters.maxFileSizeMb).setDynamicTooltip().onChange((v) => {
            filters.maxFileSizeMb = v;
            saveFilters();
          });
        }));

    // 4. Vault configuration sync (all OFF by default)
    const configSync = { ...info.configSync };
    const saveConfig = () => {
      void this.#plugin.updateSyncSettings({ configSync: { ...configSync } }).then(() => {
        new Notice("Vault configuration sync updated");
      }, (e: unknown) => new Notice(formatError(e)));
    };

    createSection(containerEl, "Vault configuration sync")
      .addSetting((s) => s.setName("Appearance & themes")
        .setDesc("Sync .obsidian/appearance.json and theme CSS/manifest files.")
        .addToggle((t) => t.setValue(configSync.appearance).onChange((v) => { configSync.appearance = v; saveConfig(); })))
      .addSetting((s) => s.setName("CSS snippets")
        .setDesc("Sync .obsidian/snippets/*.css.")
        .addToggle((t) => t.setValue(configSync.snippets).onChange((v) => { configSync.snippets = v; saveConfig(); })))
      .addSetting((s) => s.setName("Hotkeys")
        .setDesc("Sync .obsidian/hotkeys.json.")
        .addToggle((t) => t.setValue(configSync.hotkeys).onChange((v) => { configSync.hotkeys = v; saveConfig(); })))
      .addSetting((s) => s.setName("Core settings")
        .setDesc("Sync app.json, core-plugins.json, and types.json.")
        .addToggle((t) => t.setValue(configSync.coreSettings).onChange((v) => { configSync.coreSettings = v; saveConfig(); })))
      .addSetting((s) => s.setName("Community plugin settings")
        .setDesc("Sync .obsidian/plugins/*/data.json for your other plugins. Workspaces, binaries, and CloudSync credentials are never synced.")
        .addToggle((t) => t.setValue(Boolean(configSync.pluginSettings)).onChange((v) => { configSync.pluginSettings = v; saveConfig(); })));

    // 5. Pairing & Advanced
    const hasOwner = this.#plugin.hasOwnerCredential;
    createSection(containerEl, "Pairing & Advanced")
      .addSetting((s) => s.setName("Pair a new device (QR)")
        .setDesc("Generate a 1-click QR pairing code for another device or vault.")
        .addButton((btn) => btn.setButtonText("Pair").onClick(() => {
          new GeneratePairingModal(this.app, this.#plugin).open();
        })))
      .addSetting((s) => s.setName("Owner credential")
        .setDesc(hasOwner ? "Saved encrypted with your passphrase." : "Not saved on this device.")
        .addButton((btn) => {
          if (hasOwner) {
            btn.setButtonText("Remove").setWarning().onClick(() => {
              void this.#plugin.removeOwnerCredential().then(() => {
                new Notice("Saved owner credential removed");
                this.display();
              });
            });
          } else {
            btn.setButtonText("Save").onClick(() => {
              new OwnerCredentialModal(this.app, this.#plugin, () => this.display()).open();
            });
          }
        }))
      .addSetting((s) => s.setName("Server admin (Users & invites)")
        .setDesc("Issue account invites, manage hosted users and quotas, or claim an admin username.")
        .addButton((btn) => btn.setButtonText("Manage").onClick(() => {
          new ServerAdminModal(this.app, this.#plugin, () => this.display()).open();
        })))
      .addSetting((s) => s.setName("Disconnect this device")
        .setDesc("Remove CloudSync from this local vault without deleting local notes or remote history.")
        .addButton((btn) => btn.setButtonText("Disconnect").setWarning().onClick(() => {
          new DisconnectModal(this.app, this.#plugin, () => this.display()).open();
        })));
  }
}
