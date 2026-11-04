---
version: alpha
name: "NtWarden native UI"
description: "Dense Windows inspection workbench with docked tables, logs and performance charts."
colors:
  primary: "#2EDBFA"
  background: "#03080D"
  text: "#D1FFF5"
  success: "#2EF594"
  border: "#1AE0D1"
typography:
  sans:
    fontFamily: "Dear ImGui bundled default"
  mono:
    fontFamily: "Dear ImGui bundled default"
rounded:
  DEFAULT: "2px"
  scrollbar: "3px"
spacing:
  window-border: "1px"
  frame-border: "1px"
components:
  table: {}
  button: {}
  dialog: {}
  scrollbar: {}
---

# NtWarden native design

The reference is the existing Windows inspection workbench: Explorer tabs above docked Logger and Performance panels. The product serves technical Windows users who need dense, comparable process/kernel records and explicit inspection actions. English labels and existing Windows/native value formatting remain canonical; no specific geographic market or Japanese locale is asserted.

`NtWarden/Utils.cpp` owns runtime colors and shared ImGui geometry; this document mirrors that implementation, including alpha values in code. Neon Blue Green remains the default; Classic, Light, Dark and Red Samurai remain selectable. The hexadecimal palette above records the default opaque RGB roles, not replacement generated tokens. ImGui owns inherited spacing, bundled default typography, keyboard focus, hover/active/disabled treatment and scrollbars. No web stylesheet or new font/icon system is introduced.

Keep 2px control/panel corners, 3px scrollbar corners and 1px frame/window borders from ApplySharedStyleTuning. Platform viewport window corners use the existing 0px override. Dark cyan surfaces, blue/green accents, subtle row stripes and existing process highlight colors carry hierarchy. Charts retain their CPU/RAM/GPU/network colors and dense numeric summaries. Logger retains user blue and kernel amber with light-theme variants.

Tables own horizontal and vertical scrolling; docking and inner tabs retain their established structure. Initial and minimum outer-window dimensions fit the monitor work area, including a 1024×768 guest. Columns remain available through table scrolling/hiding. Background collection retains the current panel footprint and cached rows. Full log messages remain available through hover detail and copy, while the visible list uses fixed-height clipped rows.

Options adds VM mode, Show pet, and Extra native viewports using existing ImGui checkboxes. Show pet defaults OFF and disabled pets never render/advance. VM mode suppresses ornamentation and ordinary additional viewports, while the independent performance overlay remains available. This is a performance/ownership change; it does not redesign navigation, feature coverage, artwork or native controls.

Live visual, accessibility, narrow-window and VM measurement evidence remains pending: this task uses compilation and deterministic fixtures, without launching the GUI.
