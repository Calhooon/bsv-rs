# Lane b-brd44: a broadcaster's `new` builds through its configuration (#1044)

**Base.** `origin/beta` at `cbff0363` (carried from `1cff1a8a`).

**The issue.** #1044 asks that a broadcaster's `new` build through its configuration, so a default figure lives in one place, and that the same question be asked of ARC and WhatsOnChain. It names Teranode's 30,000 ms as written twice, once in `TeranodeBroadcaster::new` and once in `TeranodeConfig`'s own constructor.

**What the base holds.**

| Door | Figure written beside the configuration's | Now |
|---|---|---|
| `WhatsOnChainBroadcaster::with_base_url` | `timeout_ms: 30_000` (also in `WocBroadcastConfig::default`) | `with_config(WocBroadcastConfig { network, api_key, base_url, ..Default::default() })` |
| `TeranodeBroadcaster::new` | `timeout_ms: 30_000` (also in `TeranodeConfig::new`) | `with_config(TeranodeConfig::new(url).with_api_key(api_key))` |
| `ArcBroadcaster::default`, `new` | none on this base: #1066 already builds both from `ArcConfig` (`holding(ArcConfig::default())`, `with_config`) | unchanged; a test pins it |

`WhatsOnChainBroadcaster::new` already took the default's fields; it now builds through `with_config` too, so the client is made in one place per broadcaster.

**Tests.** `every_door_without_a_timeout_carries_the_configs_default_1044` (`whatsonchain.rs`), `new_carries_the_configs_figures_1044` (`teranode.rs`) and `new_and_default_carry_the_configs_default_figures_1044` (`arc.rs`). RED: a scratch copy of the base with the tests overlaid and the WhatsOnChain and Teranode configuration figures moved to 31,000 ms fails the two; the same moves over the change pass them. The ARC test passes on the base, its doors having moved with #1066.

**No behaviour change.** No figure, URL, request, answer, refusal or public item moves. The stable line takes emergency fixes only, so this is on `beta` alone.
