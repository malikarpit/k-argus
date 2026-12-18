# Challenge Lab compatibility entrypoint

The six original Lab cases are integrated into the unified local application alongside the broader component and native proof journey.

```sh
python3 Display_unit/backend/app.py rehearse  # prepare native guest and component binaries once
bash lab/lab.sh show             # opens the shared Challenge Lab view
bash lab/lab.sh run rogue_peer   # one allowlisted component check; stop active UI first
bash lab/lab.sh prepare          # compatibility alias for rehearsal, not VM preparation
```

The component challenges retain their exact allowlisted commands and source limitations. A passing local challenge is not cross-host, BPF effect or release proof. Freshness follows the complete suite source fingerprint. See [the display unit guide](../Display_unit/README.md) for native freeze/recovery, replay, exports and the optional three-VM transport campaign. Original helpers and case metadata are preserved.
