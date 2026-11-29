import { App, Modal, Notice, Setting } from "obsidian";
import type { DeletedFileEntry } from "../../client/reconcile.ts";
import type { ActivityEvent } from "../activity-log.ts";
import { diffText } from "../diff.ts";
import type CloudSyncPlugin from "../main.ts";
import { UnlockModal } from "./account.ts";
import { decodePreviewText, formatBytes, formatError } from "./shared.ts";

export class ExcludedFoldersModal extends Modal {
  readonly #plugin: CloudSyncPlugin;
  readonly #onSaved: () => void;

  constructor(app: App, plugin: CloudSyncPlugin, onSaved: () => void) {
    super(app);
    this.#plugin = plugin;
    this.#onSaved = onSaved;
  }

  onOpen(): void {
    this.setTitle("Excluded folders");
    const { contentEl } = this;
    contentEl.empty();

    contentEl.createEl("p", {
      cls: "setting-item-description",
      text: "Enter one folder path per line (for example: Archive or Private/Drafts). Excluded files stay local and are never deleted remotely.",
    });

    let value = (this.#plugin.profileInfo?.excludedFolders ?? []).join("\n");
    const area = contentEl.createEl("textarea", { cls: "cs-textarea" });
    area.rows = 7;
    area.placeholder = "Archive\nLarge Media";
    area.value = value;
    area.addEventListener("input", () => { value = area.value; });

    const footer = contentEl.createDiv({ cls: "modal-button-container" });
    footer.createEl("button", { text: "Cancel" }).addEventListener("click", () => this.close());
    footer.createEl("button", { text: "Save", cls: "mod-cta" }).addEventListener("click", () => {
      const list = value.split("\n").map((s) => s.trim()).filter(Boolean);
      void this.#plugin.updateSyncSettings({ excludedFolders: list }).then(() => {
        new Notice("Excluded folders updated");
        this.close();
        this.#onSaved();
      }, (error: unknown) => new Notice(formatError(error)));
    });
  }
}

export class IssuesModal extends Modal {
  readonly #plugin: CloudSyncPlugin;

  constructor(app: App, plugin: CloudSyncPlugin) {
    super(app);
    this.#plugin = plugin;
  }

  onOpen(): void {
    this.setTitle("CloudSync status");
    void this.#render();
  }

  async #render(): Promise<void> {
    const { contentEl } = this;
    contentEl.empty();

    const info = this.#plugin.profileInfo;
    const summaryText = info
      ? `${info.vaultName} · ${info.deviceName} · ${this.#plugin.liveConnected ? "Live push" : "Polling"}`
      : "Not connected";
    new Setting(contentEl)
      .setName(this.#plugin.status)
      .setDesc(summaryText)
      .addButton((btn) => {
        if (this.#plugin.unlocked && !this.#plugin.pendingBootstrap) {
          btn.setButtonText("Sync now").setCta().onClick(() => {
            void this.#plugin.syncNow().then(() => { new Notice(`CloudSync · ${this.#plugin.status}`); void this.#render(); },
              (e: unknown) => new Notice(formatError(e)));
          });
        } else if (this.#plugin.connected && !this.#plugin.scopeMismatch && !this.#plugin.invalidProfile) {
          btn.setButtonText("Unlock").setCta().onClick(() => {
            this.close();
            new UnlockModal(this.app, this.#plugin).open();
          });
        } else {
          btn.setButtonText("Close").onClick(() => this.close());
        }
      });

    if (this.#plugin.pendingBootstrap && this.#plugin.unlocked) {
      new Setting(contentEl).setName("Save your recovery kit").setHeading();
      const kit = this.#plugin.pendingRecoveryKit();
      contentEl.createEl("pre", { cls: "cs-code", text: kit });
      const footer = contentEl.createDiv({ cls: "modal-button-container" });
      footer.createEl("button", { text: "Copy recovery kit" }).addEventListener("click", () => {
        void navigator.clipboard?.writeText(kit);
        new Notice("Recovery kit copied");
      });
      footer.createEl("button", { text: "I saved my recovery kit", cls: "mod-cta" }).addEventListener("click", () => {
        void this.#plugin.confirmInitialKey().then(() => {
          new Notice("Vault key confirmed. Sync started.");
          void this.#render();
        }, (error: unknown) => { new Notice(formatError(error)); void this.#render(); });
      });
      return;
    }

    const state = await this.#plugin.readState();
    if (!state) return;

    if (state.checkpoint) {
      new Setting(contentEl)
        .setName("Applied revision")
        .setDesc(`Revision ${state.checkpoint.revision}`);
    }

    if (state.recoveryRequested) {
      new Setting(contentEl)
        .setName("Recovered vault generation")
        .setDesc("The service is serving a restored generation. Confirm to reconcile with it.")
        .addButton((btn) => btn.setButtonText("Confirm recovery").setCta().onClick(() => {
          void this.#plugin.confirmRecovery().then(() => this.close(), (e: unknown) => new Notice(formatError(e)));
        }));
    }

    const held = Object.entries(state.heads).filter(([, head]) => head.held && head.digest !== "filtered");
    if (held.length > 0) {
      new Setting(contentEl).setName("Held files").setHeading();
      for (const [fileId, head] of held) {
        new Setting(contentEl).setName(head.localPath).setDesc("Kept local after a host limit.")
          .addButton((btn) => btn.setButtonText("Resume sync").onClick(() => {
            void this.#plugin.resumeHeldFile(fileId).then(() => this.#render(), (e: unknown) => new Notice(formatError(e)));
          }));
      }
    }

    const missing = await this.#plugin.missingLocalFiles();
    if (missing.length > 0) {
      new Setting(contentEl).setName("Missing local files").setHeading();
      for (const item of missing) {
        new Setting(contentEl).setName(item.localPath)
          .addButton((btn) => btn.setButtonText("Redownload").setCta().onClick(() => {
            void this.#plugin.redownloadMissing(item.fileId).then(() => this.#render(), (e: unknown) => new Notice(formatError(e)));
          }))
          .addButton((btn) => btn.setButtonText("Delete remotely").setWarning().onClick(() => {
            void this.#plugin.deleteMissingRemote(item.localPath).then(() => this.#render(), (e: unknown) => new Notice(formatError(e)));
          }));
      }
    }

    const conflicts = await this.#plugin.listActiveConflicts();
    if (conflicts.length > 0) {
      new Setting(contentEl)
        .setName(`${conflicts.length} active ${conflicts.length === 1 ? "conflict" : "conflicts"}`)
        .setDesc("Compare versions side-by-side and resolve in 1 click.")
        .addButton((btn) => btn.setButtonText("Resolve conflicts").setCta().onClick(() => {
          this.close();
          new ConflictResolveModal(this.app, this.#plugin).open();
        }));
    }

    if (state.issueList.length > 0) {
      new Setting(contentEl).setName("Sync issues").setHeading();
      for (const issue of state.issueList) {
        new Setting(contentEl)
          .setName(`${issue.kind}${issue.detail ? ` (${issue.detail})` : ""}`)
          .setDesc(issue.paths.join(", ") || "Review vault settings and connectivity");
      }
      if (state.issueList.some(({ kind }) => ["conflict", "collision", "unsupported"].includes(kind))) {
        new Setting(contentEl).addButton((btn) => btn.setButtonText("Clear resolved issues").onClick(() => {
          void this.#plugin.dismissIssues().then(() => this.#render(), (e: unknown) => new Notice(formatError(e)));
        }));
      }
    } else if (held.length === 0 && missing.length === 0) {
      contentEl.createEl("p", { cls: "setting-item-description", text: "No sync issues." });
    }
  }
}

export class VersionsModal extends Modal {
  readonly #plugin: CloudSyncPlugin;
  readonly #initialPath: string | undefined;

  constructor(app: App, plugin: CloudSyncPlugin, initialPath?: string) {
    super(app);
    this.#plugin = plugin;
    this.#initialPath = initialPath;
  }

  onOpen(): void {
    this.setTitle("Version history");
    this.modalEl.addClass("cs-modal-wide");
    void this.#render();
  }

  async #render(): Promise<void> {
    const { contentEl } = this;
    contentEl.empty();

    const state = await this.#plugin.readState();
    const files = Object.entries(state?.heads ?? {})
      .filter(([, head]) => head.digest !== "filtered")
      .sort(([, a], [, b]) => a.path.localeCompare(b.path));

    if (files.length === 0) {
      contentEl.createEl("p", { cls: "setting-item-description", text: "No synced files have retained versions yet." });
      return;
    }

    let selectedId = files.find(([, head]) => head.path === this.#initialPath || head.localPath === this.#initialPath)?.[0] ?? files[0]![0];
    let filterText = "";
    let destination = "";
    let cursor: string | null = null;

    new Setting(contentEl).setName("Filter files").addSearch((search) => {
      search.setPlaceholder("Search notes...").onChange((v) => {
        filterText = v.trim().toLowerCase();
        populateSelect();
      });
    });

    let selectEl!: HTMLSelectElement;
    new Setting(contentEl).setName("File").addDropdown((dropdown) => {
      selectEl = dropdown.selectEl;
      dropdown.onChange((value) => {
        selectedId = value;
        cursor = null;
        void loadVersions(false);
      });
    });

    new Setting(contentEl)
      .setName("Restore path (optional)")
      .setDesc("Leave blank to restore to the original path.")
      .addText((text) => text.setPlaceholder("Restored/note.md").onChange((v) => { destination = v.trim(); }));

    const listEl = contentEl.createDiv({ cls: "cs-scroll-list" });
    const previewEl = contentEl.createDiv({ cls: "cs-preview-pane" });

    const populateSelect = () => {
      selectEl.empty();
      const matching = files.filter(([, head]) => !filterText || head.path.toLowerCase().includes(filterText));
      for (const [fileId, head] of matching) {
        const option = document.createElement("option");
        option.value = fileId;
        option.textContent = head.digest === null ? `${head.path} (deleted)` : head.path;
        selectEl.appendChild(option);
      }
      if (matching.length > 0) {
        if (!matching.some(([id]) => id === selectedId)) {
          selectedId = matching[0]![0];
          cursor = null;
          void loadVersions(false);
        }
        selectEl.value = selectedId;
      }
    };

    const showPreview = async (fileId: string, revision: number, versionPath: string) => {
      previewEl.empty();
      previewEl.createEl("p", { cls: "setting-item-description", text: "Decrypting preview..." });
      try {
        const downloaded = await this.#plugin.downloadVersionBytes(fileId, revision);
        previewEl.empty();
        if (!downloaded) {
          previewEl.createEl("p", { cls: "setting-item-description", text: "Deletion tombstone (no content)." });
          return;
        }
        const versionText = decodePreviewText(downloaded.bytes);
        if (versionText === null) {
          previewEl.createEl("p", { cls: "setting-item-description", text: `Binary or large file (${formatBytes(downloaded.bytes.byteLength)}).` });
          return;
        }
        const currentText = await this.#plugin.readLocalFileText(versionPath);
        let mode: "diff" | "raw" = currentText !== null ? "diff" : "raw";

        const headerSetting = new Setting(previewEl)
          .setName(`Preview · Rev ${revision}`)
          .setDesc(formatBytes(downloaded.bytes.byteLength));
        if (currentText !== null) {
          headerSetting.addDropdown((dd) => {
            dd.addOption("diff", "Diff vs current").addOption("raw", "Raw text").setValue(mode).onChange((val) => {
              mode = val as "diff" | "raw";
              renderBody();
            });
          });
        }
        const body = previewEl.createDiv();

        const renderBody = () => {
          body.empty();
          if (mode === "diff" && currentText !== null) {
            const result = diffText(currentText, versionText);
            const code = body.createDiv({ cls: "cs-diff-view" });
            for (const line of result.lines) {
              const row = code.createDiv({
                cls: line.kind === "add" ? "cs-diff-add" : line.kind === "remove" ? "cs-diff-remove" : "cs-diff-same",
              });
              row.setText((line.kind === "add" ? "+ " : line.kind === "remove" ? "- " : "  ") + line.text);
            }
          } else {
            body.createEl("pre", { cls: "cs-diff-view", text: versionText });
          }
        };
        renderBody();
      } catch (error) {
        previewEl.empty();
        previewEl.createEl("p", { cls: "cs-error", text: formatError(error) });
      }
    };

    const loadVersions = async (append: boolean) => {
      if (!append) {
        listEl.empty();
        previewEl.empty();
      }
      try {
        const page = await this.#plugin.retained(selectedId, cursor);
        cursor = page.nextCursor;
        for (const version of page.versions) {
          const item = new Setting(listEl)
            .setName(`Rev ${version.revision} · ${version.kind}`)
            .setDesc(`${new Date(version.committedAtMs).toLocaleString()} · ${version.path}`);
          if (version.kind !== "delete") {
            item.addButton((btn) => btn.setButtonText("Preview").onClick(() => {
              void showPreview(selectedId, version.revision, version.path);
            }));
            item.addButton((btn) => btn.setButtonText("Restore").setCta().onClick(() => {
              void this.#plugin.restoreVersion(selectedId, version.revision, destination || undefined).then(() => {
                new Notice(`Restored rev ${version.revision}`);
                this.close();
              }, (error: unknown) => new Notice(formatError(error)));
            }));
          }
        }
        if (cursor !== null) {
          const more = new Setting(listEl).addButton((btn) => btn.setButtonText("Load older versions").onClick(() => {
            more.settingEl.remove();
            void loadVersions(true);
          }));
        }
      } catch (error) {
        listEl.createEl("p", { cls: "cs-error", text: formatError(error) });
      }
    };

    populateSelect();
    await loadVersions(false);
  }
}

export class DeletedFilesModal extends Modal {
  readonly #plugin: CloudSyncPlugin;

  constructor(app: App, plugin: CloudSyncPlugin) {
    super(app);
    this.#plugin = plugin;
  }

  onOpen(): void {
    this.setTitle("Deleted files");
    this.modalEl.addClass("cs-modal-wide");
    void this.#render();
  }

  async #render(): Promise<void> {
    const { contentEl } = this;
    contentEl.empty();

    const deleted = await this.#plugin.deletedFiles();
    if (deleted.length === 0) {
      contentEl.createEl("p", { cls: "setting-item-description", text: "No deleted files in retained history." });
      return;
    }

    let query = "";
    new Setting(contentEl).setName("Search").addSearch((search) => {
      search.setPlaceholder("Filter deleted paths...").onChange((v) => {
        query = v.trim().toLowerCase();
        renderList();
      });
    });

    const listEl = contentEl.createDiv({ cls: "cs-scroll-list" });
    const previewEl = contentEl.createDiv({ cls: "cs-preview-pane" });

    const findLastNonDelete = async (entry: DeletedFileEntry): Promise<{ revision: number; path: string } | null> => {
      let cursor: string | null = null;
      do {
        const page = await this.#plugin.retained(entry.fileId, cursor);
        const prior = page.versions.find((v) => v.kind !== "delete");
        if (prior) return { revision: prior.revision, path: prior.path };
        cursor = page.nextCursor;
      } while (cursor !== null);
      return null;
    };

    const previewDeleted = async (entry: DeletedFileEntry) => {
      previewEl.empty();
      previewEl.createEl("p", { cls: "setting-item-description", text: "Loading pre-delete preview..." });
      try {
        const prior = await findLastNonDelete(entry);
        if (!prior) {
          previewEl.empty();
          previewEl.createEl("p", { cls: "setting-item-description", text: "Pre-delete content has expired from retention." });
          return;
        }
        const downloaded = await this.#plugin.downloadVersionBytes(entry.fileId, prior.revision);
        previewEl.empty();
        if (!downloaded) return;
        new Setting(previewEl).setName(prior.path).setDesc(`Rev ${prior.revision} · ${formatBytes(downloaded.bytes.byteLength)}`);
        const text = decodePreviewText(downloaded.bytes);
        if (text !== null) {
          previewEl.createEl("pre", { cls: "cs-diff-view", text });
        } else {
          previewEl.createEl("p", { cls: "setting-item-description", text: "Binary file preview unavailable." });
        }
      } catch (error) {
        previewEl.empty();
        previewEl.createEl("p", { cls: "cs-error", text: formatError(error) });
      }
    };

    const restoreDeleted = async (entry: DeletedFileEntry, rowEl: HTMLElement) => {
      try {
        const prior = await findLastNonDelete(entry);
        if (!prior) {
          new Notice("This deleted file's content has expired from retention");
          return;
        }
        if (!(await this.#plugin.localFileExists(prior.path))) {
          await this.#plugin.restoreVersion(entry.fileId, prior.revision);
          new Notice(`Restored ${prior.path}`);
          await this.#render();
          return;
        }
        let altPath = prior.path.replace(/(\.[^/.]+)?$/, " (restored)$1");
        new Setting(rowEl)
          .setName("Path already exists locally")
          .setDesc("Choose an alternate path to restore safely.")
          .addText((text) => text.setValue(altPath).onChange((v) => { altPath = v.trim(); }))
          .addButton((btn) => btn.setButtonText("Restore").setCta().onClick(() => {
            void this.#plugin.restoreVersion(entry.fileId, prior.revision, altPath).then(() => {
              new Notice(`Restored to ${altPath}`);
              void this.#render();
            }, (error: unknown) => new Notice(formatError(error)));
          }));
      } catch (error) {
        new Notice(formatError(error));
      }
    };

    const renderList = () => {
      listEl.empty();
      const filtered = deleted.filter((entry) => !query || entry.path.toLowerCase().includes(query));
      for (const entry of filtered) {
        const wrapper = listEl.createDiv();
        new Setting(wrapper)
          .setName(entry.path)
          .setDesc(`Deleted at revision ${entry.revision}`)
          .addButton((btn) => btn.setButtonText("Preview").onClick(() => { void previewDeleted(entry); }))
          .addButton((btn) => btn.setButtonText("Restore").setCta().onClick(() => { void restoreDeleted(entry, wrapper); }));
      }
    };

    renderList();
  }
}

export class SyncLogModal extends Modal {
  readonly #plugin: CloudSyncPlugin;

  constructor(app: App, plugin: CloudSyncPlugin) {
    super(app);
    this.#plugin = plugin;
  }

  onOpen(): void {
    this.setTitle("Sync activity");
    this.modalEl.addClass("cs-modal-wide");
    const { contentEl } = this;
    contentEl.empty();

    let activeFilter: "all" | "changes" | "conflict" | "skip" | "error" = "all";
    let search = "";

    new Setting(contentEl)
      .setName("Filter")
      .addDropdown((dd) => {
        dd.addOption("all", "All events")
          .addOption("changes", "File changes")
          .addOption("conflict", "Conflicts")
          .addOption("skip", "Skipped")
          .addOption("error", "Errors")
          .setValue(activeFilter)
          .onChange((val) => {
            activeFilter = val as typeof activeFilter;
            renderEntries();
          });
      })
      .addSearch((s) => {
        s.setPlaceholder("Search...").onChange((v) => {
          search = v.trim().toLowerCase();
          renderEntries();
        });
      });

    const listEl = contentEl.createDiv({ cls: "cs-log-list" });

    const matchesFilter = (entry: ActivityEvent): boolean => {
      if (activeFilter === "changes" && !["upload", "download", "rename", "delete", "restore"].includes(entry.kind)) return false;
      if (activeFilter === "conflict" && entry.kind !== "conflict") return false;
      if (activeFilter === "skip" && entry.kind !== "skip") return false;
      if (activeFilter === "error" && entry.kind !== "error") return false;
      if (search) {
        const hay = `${entry.kind} ${entry.path ?? ""} ${entry.detail ?? ""}`.toLowerCase();
        if (!hay.includes(search)) return false;
      }
      return true;
    };

    const renderEntries = () => {
      listEl.empty();
      const items = [...this.#plugin.activityLog.entries()].reverse().filter(matchesFilter);
      if (items.length === 0) {
        listEl.createEl("p", { cls: "setting-item-description", text: "No activity events yet." });
        return;
      }
      for (const entry of items) {
        const row = listEl.createDiv({ cls: "cs-log-row" });
        row.createSpan({ cls: "cs-log-time", text: new Date(entry.timestamp).toLocaleTimeString() });
        row.createSpan({ cls: "cs-log-kind", text: entry.kind });
        const desc = [entry.path, entry.detail, entry.bytes !== undefined ? formatBytes(entry.bytes) : ""].filter(Boolean).join(" · ");
        row.createSpan({ text: desc });
      }
    };

    renderEntries();

    const footer = contentEl.createDiv({ cls: "modal-button-container" });
    footer.createEl("button", { text: "Clear" }).addEventListener("click", () => {
      this.#plugin.activityLog.clear();
      renderEntries();
    });
    footer.createEl("button", { text: "Copy redacted log", cls: "mod-cta" }).addEventListener("click", () => {
      void this.#plugin.activityLog.formatRedacted().then((text) => {
        void navigator.clipboard?.writeText(text);
        new Notice("Redacted log copied");
      });
    });
  }
}

export class ConflictResolveModal extends Modal {
  readonly #plugin: CloudSyncPlugin;

  constructor(app: App, plugin: CloudSyncPlugin) {
    super(app);
    this.#plugin = plugin;
  }

  onOpen(): void {
    this.setTitle("Resolve sync conflicts");
    this.modalEl.addClass("cs-modal-wide");
    void this.#render();
  }

  async #render(): Promise<void> {
    const { contentEl } = this;
    contentEl.empty();

    const pairs = await this.#plugin.listActiveConflicts();
    if (pairs.length === 0) {
      contentEl.createEl("p", { cls: "setting-item-description", text: "No active sync conflicts." });
      return;
    }

    let selectedIndex = 0;
    const diffContainer = contentEl.createDiv();
    const errorEl = contentEl.createEl("p", { cls: "cs-error" });

    if (pairs.length > 1) {
      new Setting(contentEl).setName("Conflict").addDropdown((dd) => {
        pairs.forEach((pair, idx) => dd.addOption(String(idx), pair.originalPath));
        dd.setValue("0").onChange((v) => {
          selectedIndex = Number(v);
          void renderPair();
        });
      });
    }

    const renderPair = async () => {
      diffContainer.empty();
      errorEl.textContent = "";
      const pair = pairs[selectedIndex]!;

      new Setting(diffContainer)
        .setName(pair.originalPath)
        .setDesc(`Conflict copy: ${pair.conflictPath}`)
        .addButton((btn) => btn.setButtonText("Open side-by-side").onClick(() => {
          this.close();
          void this.#plugin.openFilesSideBySide(pair.originalPath, pair.conflictPath);
        }));

      const [currentText, conflictText] = await Promise.all([
        this.#plugin.readLocalFileText(pair.originalPath),
        this.#plugin.readLocalFileText(pair.conflictPath),
      ]);

      if (currentText !== null && conflictText !== null) {
        const result = diffText(currentText, conflictText);
        const summary = result.added === 0 && result.removed === 0
          ? "Both files have identical content."
          : `Conflict copy has +${result.added} added / -${result.removed} removed lines compared to current.`;
        diffContainer.createEl("p", { cls: "setting-item-description", text: summary });
        const code = diffContainer.createDiv({ cls: "cs-diff-view" });
        for (const line of result.lines) {
          const row = code.createDiv({
            cls: line.kind === "add" ? "cs-diff-add" : line.kind === "remove" ? "cs-diff-remove" : "cs-diff-same",
          });
          row.setText((line.kind === "add" ? "+ " : line.kind === "remove" ? "- " : "  ") + line.text);
        }
      } else {
        diffContainer.createEl("p", { cls: "setting-item-description", text: "Binary file conflict. Choose which version to keep." });
      }

      const resolve = async (choice: "keep-current" | "use-conflict" | "combine") => {
        errorEl.textContent = "";
        try {
          await this.#plugin.resolveConflict(pair.originalPath, pair.conflictPath, choice);
          new Notice("Conflict resolved");
          await this.#render();
        } catch (error) {
          errorEl.textContent = formatError(error);
        }
      };

      const footer = diffContainer.createDiv({ cls: "modal-button-container" });
      footer.createEl("button", { text: "Keep current" }).addEventListener("click", () => { void resolve("keep-current"); });
      footer.createEl("button", { text: "Use conflict copy" }).addEventListener("click", () => { void resolve("use-conflict"); });
      if (currentText !== null && conflictText !== null) {
        footer.createEl("button", { text: "Combine with markers", cls: "mod-cta" }).addEventListener("click", () => { void resolve("combine"); });
      }
    };

    contentEl.appendChild(diffContainer);
    contentEl.appendChild(errorEl);
    await renderPair();
  }
}

export class VaultHealthModal extends Modal {
  readonly #plugin: CloudSyncPlugin;

  constructor(app: App, plugin: CloudSyncPlugin) {
    super(app);
    this.#plugin = plugin;
  }

  onOpen(): void {
    this.setTitle("Vault health check");
    void this.#render();
  }

  async #render(): Promise<void> {
    const { contentEl } = this;
    contentEl.empty();
    contentEl.createEl("p", { cls: "setting-item-description", text: "Inspecting local vault, encrypted journal, and remote server..." });

    const report = await this.#plugin.getHealthReport();
    contentEl.empty();
    if (!report) {
      contentEl.createEl("p", { cls: "setting-item-description", text: "Unlock CloudSync to run a health check." });
      return;
    }

    const revMatch = report.checkpointRevision !== null && report.remoteRevision !== null
      ? (report.checkpointRevision === report.remoteRevision ? "In sync" : `Local rev ${report.checkpointRevision} / Remote rev ${report.remoteRevision}`)
      : `Local rev ${report.checkpointRevision ?? "none"}`;

    const paceSummary = report.effectivePace === "live"
      ? `Live (${report.activePeers} ${report.activePeers === 1 ? "peer" : "peers"} online)`
      : report.effectivePace === "solo"
        ? "Quiet solo mode (0 peers online)"
        : report.effectivePace === "eco"
          ? "Eco mode"
          : "Polling fallback";
    new Setting(contentEl).setName("Sync state").setDesc(`${revMatch} · ${paceSummary} · Setting: ${report.syncPace}`);
    new Setting(contentEl).setName("Tracked files").setDesc(`${report.syncedCount} synced · ${report.localFileCount} local visible · ${report.deletedCount} tombstones`);
    new Setting(contentEl).setName("Filtered & excluded").setDesc(`${report.filteredCount} skipped by local filters on this device`);
    new Setting(contentEl).setName("Issues").setDesc(`${report.conflictCount} conflicts · ${report.heldCount} held · ${report.missingCount} missing locally`);
    if (report.blobBytes !== null && report.quotaBytes !== null) {
      new Setting(contentEl).setName("Remote storage").setDesc(`${formatBytes(report.blobBytes)} of ${formatBytes(report.quotaBytes)} used`);
    }
    new Setting(contentEl).setName("Live features").setDesc(`Auto-merge: ${report.autoMergeEnabled ? "On" : "Off"} · Live cursors: ${report.liveCursorsEnabled ? "On" : "Off"}`);

    const footer = contentEl.createDiv({ cls: "modal-button-container" });
    footer.createEl("button", { text: "Close" }).addEventListener("click", () => this.close());
    footer.createEl("button", { text: "Force full rescan", cls: "mod-cta" }).addEventListener("click", () => {
      void this.#plugin.forceFullRescan().then(() => {
        new Notice("Full byte-verified rescan complete");
        void this.#render();
      }, (error: unknown) => new Notice(formatError(error)));
    });
  }
}
