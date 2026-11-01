# Local artifact tools

[Home](../README.md) · [Writing guide](../writing-guide.md) · [Diagram catalogue](../diagrams/README.md)

These small helpers generate the local reading artifacts from the Markdown and diagram data. They do not install dependencies, fetch project data, publish content, or modify implementation files. Use the bundled dependency paths returned by Codex's `load_workspace_dependencies` tool.

## Source and output ownership

| Input | Generated output |
|---|---|
| Numbered Markdown chapters | Connected chapter navigation, offline handbook, PDF input |
| `diagrams/diagram-data.json` | Editable DOT files, rendered SVGs, PNG figures, diagram catalogue |
| `handbook.css` and `handbook.js` | Embedded style and local learning interactions in `index.html` |
| Parsed Markdown and local PNG figures | Printable PDF with contents, bookmarks, tables, and illustrations |

Edit the Markdown and diagram data, then rebuild. The DOT/SVG files and handbook are generated outputs; changes made only to them are overwritten on rebuild. Custom sequence/budget/queue geometry lives in `build-artifacts.mjs`, using the named data/assumptions documented in the corresponding chapter.

## Rebuild on this workstation

From this folder's parent (`docs/system-explanation`), use the already installed runtime paths:

```text
/Users/arpit/.cache/codex-runtimes/codex-primary-runtime/dependencies/node/bin/node tools/build-artifacts.mjs /Users/arpit/.cache/codex-runtimes/codex-primary-runtime/dependencies/node/node_modules
/Users/arpit/.cache/codex-runtimes/codex-primary-runtime/dependencies/python/bin/python3 tools/build-pdf.py
/Users/arpit/.cache/codex-runtimes/codex-primary-runtime/dependencies/node/bin/node tools/check-guide.mjs /Users/arpit/.cache/codex-runtimes/codex-primary-runtime/dependencies/node/node_modules
```

These paths identify this local Codex bundle, not a general installation requirement. On another workstation, locate approved existing dependencies before running the helpers. No automatic package download is provided. PDF generation uses ReportLab, Pillow, and the local Arial fonts; the SVG renderer uses the installed Graphviz/WASM bundle and Sharp.

## Validation scope

The check script verifies local links, generated chapter anchors, source hashes, diagram resources, and expected content structure. Browser review separately checks real navigation, search, local interactions, narrow layouts, and runtime resource requests. PDF checks include extraction, bookmarks/page count, representative rendered pages, and layout inspection. Run the mandatory repository and recorder verification separately.

These are documentation checks. They do not test kernel hooks, actual peer transport, admission effects, full recovery, or resource-budget compliance.

## Artifacts to open

- [Offline handbook](../index.html): all chapters and local learning tools.
- [Printable handbook](../output/pdf/kargus-learning-handbook.pdf): snapshot with contents and chapter bookmarks.
- [Diagram catalogue](../diagrams/README.md): individual SVGs and editable diagram sources.
- [Artifact manifest](../output/artifact-manifest.json): chapter hashes and renderer identity for this edition.

The full renderer package implementations remain in the installed local dependency bundle; they are not copied into the project. The generated handbook has no CDN dependencies, external fonts, runtime API requests, or live connection to a node. Public reference links open only when a reader chooses to follow them.
