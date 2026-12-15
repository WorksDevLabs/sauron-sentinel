# Roadmap

This document separates shipped behavior from proposals. Milestones are acceptance criteria, not compatibility claims or delivery commitments.

## Current baseline · [0.4.1 Windows x64 preview](https://github.com/WorksDevLabs/sauron-sentinel/releases/tag/v0.4.1)

The portable build bundles its runtime in one executable. The Turkish **Sistem Güvenliği** panel runs a read-only check on request and keeps its results in the current window. Closing the window ends monitoring. See the [quick start](../README.md) and [desktop guide](desktop.md).

Development is paused at this preview. The following priorities apply if work resumes. No release date is scheduled.

### First priority · Keep the published build usable

- **Downloaded ZIP.** On Windows 10 and 11 x64, compare the downloaded archive with its published checksum, extract it as a standard user and open the desktop window. Record the Windows and WebView2 versions. Check that a second launch opens no duplicate collector and that closing the window releases the local port.
- **Upgrade and recovery.** Use a disposable 0.4.0 store with known notes, preferences and alerts. Reopen it twice with 0.4.1 and compare the records after each start. A locked store must produce an actionable error and preserve the original file.
- **Restricted access.** Check an unavailable event channel alongside an accessible but empty one. The dashboard should explain each state separately and continue to show the last successful scan time.

### Next priority · Make alert quality measurable

1. For each of the ten rules, document an expected match, a benign look-alike and the evidence a reviewer needs. Report missed matches and false alarms per rule with sample counts.
2. Replay duplicate, delayed and out-of-order events across a restart. Compare alert identities and review notes with a chronological run before changing collection cursors.
3. Define retention and export controls. Show the time range and fields before export and test cancellation with a disposable store.

## Earlier milestones

### 0.1 — Local telemetry foundation

- Streaming JSONL ingestion, strict versioned normalization, and deterministic event references.
- Declarative event-time detection with bounded state and cooldowns.
- Synthetic fixtures, tests, batch evidence output, and package/CI checks.

### 0.2 — Local Windows monitoring

- Read-only, selected-event Windows collector with per-channel availability and bounded results.
- Turkish loopback browser dashboard with a real event timeline and explainable alert evidence.
- SQLite history, bounded retention, recollection deduplication, and restart/recovery replay that saves previously missing alerts.
- Windows launcher with project-local setup and no automatic elevation or policy changes.
- Permission, empty-source, cap, and late-event reporting; zero alerts remain an honest result.

### 0.3 — Portable Windows desktop

- Optional native application window using the existing local dashboard and WebView2 Runtime.
- Portable Windows x64 folder/ZIP with Python dependencies included, plus checksums and license notices.
- Per-user data outside the package, a single-instance boundary, and clean window-close shutdown.
- Manual Windows package-build workflow; unsigned early release with no installer, autostart, or automatic runtime installation.

### 0.4 preview — Usability and local review

- First-use guidance and source-health explanations, including unavailable, empty, partial, and healthy collection results.
- A Turkish explanation catalog covering all 10 bundled rules, their evidence, limitations, and investigation steps.
- Persistent per-alert `new`, `reviewed`, and `expected` review states, plus notes of up to 500 Unicode characters. The unread count remains separate.
- Schema-1 preferences with notifications off, minimum severity medium, and a 15-second scan interval by default; interval changes persist across restarts.
- Additive SQLite 0/1→2 migration for preferences and unread/notification metadata that preserves existing reviews, raw alerts, and evidence.
- Opt-in, window-scoped Windows native notification attempts using fixed generic text without event details. Queue acceptance does not prove Windows delivery, and historical/replayed alerts do not create a notification storm.
- Closing the desktop window stops monitoring, the local server, and notification resources.

Automated local validation passed (449 tests, 1 expected Windows symlink skip; 93.61% branch-measured coverage). CI outcomes belong to the candidate's run record. Native GUI behavior, notification delivery, clean-machine startup, and controlled Windows alert scenarios remain unverified by the read-only checkpoint. The frozen headless diagnostic checks bundled resources, native library imports, storage, the loopback server, and shutdown; it does not validate the real application window or notification display.

## Longer term · Hardware contracts and controlled captures

RF Canvas, CSI Radar, and LabMate remain proposed targets involving Flipper Zero and ESP32 where applicable. None has a completed integration in this repository.

A hardware adapter is ready only when it has:

1. A documented export/transport protocol and supported firmware versions.
2. Bounded framing, reconnect/error handling, and explicit device identity.
3. Clock synchronization and a declared late-event policy.
4. Attribute units, calibration metadata, producer version, and provenance rules.
5. Controlled real captures clearly separated from synthetic fixtures.
6. Capture regression tests and an end-to-end hardware validation procedure.

Keep passive acquisition separate from analysis. Any future operation that transmits, changes device configuration, or interacts with a network requires a deliberate interface and authorization model.

## Research

Threat-intelligence enrichment, Sigma interoperability, learned anomaly detection, active response, and remote deployment are not implemented. Each requires clear boundaries, repeatable validation, and a maintenance plan before becoming a product capability.
