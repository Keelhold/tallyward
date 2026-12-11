<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- Copyright (c) 2026 Saivignesh-1177 (Keelhold) -->

# Flight recorder demo

```sh
python examples/flight-recorder/demo.py --out flight-demo-out
tallyward kel verify --trust flight-demo-out/keys/kel-public-keys.json flight-demo-out/bundle
```

The demo records a service account's function call, a CI command, an RPA bot's event and an AI agent's
denied call, exports an offline bundle and verifies it. It then removes the last two receipts from a copy and
shows that the verifier reports the truncation. All data is synthetic. See
[docs/FLIGHT_RECORDER.md](../../docs/FLIGHT_RECORDER.md).
