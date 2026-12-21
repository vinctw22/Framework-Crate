# Hardware verification matrix

[English](HARDWARE_VERIFICATION.md) | [繁體中文](HARDWARE_VERIFICATION.zh-TW.md)

Last updated: 2026-12-20 (Framework Crate 0.9.11)

This document separates behavior verified on real hardware from behavior covered
only by unit tests or not yet validated. It records evidence, not a guarantee for
every Framework model, firmware version, or Windows configuration.

## Status legend

- **Real hardware validated**: exercised on a physical Framework laptop through
  the installed application and EC/UI behavior was observed.
- **Unit tests only**: covered with mocked EC or pure logic tests; no real
  hardware write or sensor-failure injection was performed.
- **Not validated**: no real-hardware evidence in this verification round.

## Verification matrix

| Path | Status | Evidence / notes |
|---|---|---|
| Manual fan mode, single fan (duty set and slider adjustment) | Real hardware validated | 2026-12-20, installed Framework Crate 0.9.11 on a Framework Laptop with Intel Core Ultra Series 1 (Meteor Lake), single fan. Elevated simulated mouse/keyboard control exercised Manual 92% and slider adjustments at 29% and 79%. |
| Restore Auto / firmware fan control | Real hardware validated | Same run: tray **Exit** showed the manual-mode warning; **Restore Auto & Exit** returned fan control to firmware. |
| Manual mode persistence across relaunch | Real hardware validated | Same run: relaunch restored the saved Manual mode. |
| Curve configuration restore and steady running state | Real hardware validated | Same run: Curve configuration was restored, the app was left running in Curve mode, and that day's `app.log` contained 0 WARN/ERROR entries. Temperature-tracking accuracy was not separately measured. |
| 95 C hot floor (minimum 90% duty above 95 C) | Unit tests only | Covered by unit tests, including that duty above 90% is never capped. Not exercised on real hardware; no thermal test was performed. |
| Stale, missing, battery-only, or invalid temperature failover | Unit tests only | Covered by unit tests for unified and per-fan paths. Sensor removal/failure injection was not performed on real hardware. |
| Rate limiting, 30-second re-assert, and failover throttling | Unit tests only | Covered by unit tests. Not separately observed on real hardware in this round. |
| Multi-fan per-fan duties and per-fan curves (Unified off) | Unit tests only | Mocked EC tests only. No Framework 16 or Framework Desktop multi-fan hardware was available. |
| Intel CPU Power PL1/PL2 apply, read-back, validation, and rollback | Not validated in this round | Existing unit tests cover decode/validation paths, but the 0.9.11 real-hardware verification run did not re-test MSR writes or PawnIO loading. |
| AMD RyzenSMU read-only diagnostics and experimental writes | Not validated | No AMD hardware was available. Follow the checklist in [Ryzen_Power_Testing.md](Ryzen_Power_Testing.md). |
| PawnIO module download, handle-relative verification, promotion, rollback, and crash recovery | Unit tests only | New handle-relative promotion/recovery behavior is covered by unit tests, including directory path-swap anchoring. The network/elevated end-to-end module test remains ignored and was not run. |
| Sign-out system handover task and logoff behavior | Not validated in this round | Not exercised during the 0.9.11 manual test. Use **Restore Auto & Exit** as the documented fallback when the task cannot run. |
| Crash/kill behavior and sleep/hibernate resume | Not validated in this round | Documented limitations remain; no kill or suspend/resume test was performed in this verification round. |
| Installer build, upgrade, and uninstall guard | Partially checked | The tracked installer source compiles locally with Inno Setup 6 without installing. Elevated install/upgrade/uninstall and DACL-guard scenarios were not executed in this round. |

## Manual verification checklist

Use this checklist for future hardware validation. Get maintainer approval before
any EC/MSR write, module installation, scheduled-task registration, or thermal
failure test. Use disposable hardware or a recoverable configuration.

1. Record the date, Framework model, CPU/platform, Windows build, Framework Crate
   version, and executable hash. Back up `%APPDATA%\framework-crate\config.toml`.
2. Run the installed application elevated from Program Files. Start in Auto mode
   and confirm the fan is under firmware control.
3. Switch to Manual. Set 92%, then adjust through 79% and 29%; confirm the UI and
   fan response follow each change without errors.
4. Open the tray **Exit** action and confirm the manual-mode warning appears.
   Choose **Restore Auto & Exit** and confirm firmware fan control is restored.
5. Relaunch, confirm the saved Manual mode is restored, then switch back to Auto
   and restore the intended Curve configuration.
6. Leave the app running in Curve mode and inspect that day's
   `%APPDATA%\framework-crate\app.log` for unexpected WARN/ERROR entries.
7. Only with explicit approval and a safe setup, validate the 95 C floor and
   stale/missing/battery-only/invalid-temperature failover. Never deliberately
   overheat a production machine or inject unsafe sensor values without a
   recoverable plan.
8. On multi-fan hardware (Framework 16 or Framework Desktop), turn Unified off,
   set distinct per-fan duties and curves, and verify each fan independently.
9. On AMD hardware, follow the staged checklist in
   [Ryzen_Power_Testing.md](Ryzen_Power_Testing.md) before attempting any
   experimental write.
10. Record actual results, screenshots or log excerpts, and any failures. Remove
    serial numbers, tokens, and other private data before reporting.

A path moves to **Real hardware validated** only after the corresponding steps
are performed on physical hardware and the observed result is recorded.
