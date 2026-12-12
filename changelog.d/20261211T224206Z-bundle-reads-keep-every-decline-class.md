### Fixed: a bundle read's doors keep every decline class, the per-element parse budget among them (#1606)

- **What was wrong.** `Error::decline_or`, the mapping a bundle read's own
  refusal is written through so that a resource decline is kept as it came and
  every other error becomes the door's refusal, kept only
  `Error::BeefResourceLimit` as a decline (`matches!(error,
  Self::BeefResourceLimit(_))`), where `Error::is_decline`, the one classifier,
  classes the opt-in parse budget's proportional per-element form
  `Error::BeefElementResourceLimit` a decline too. So every decline but
  `Error::BeefResourceLimit` was mapped through the door's refusal and read as
  the door's own error, where a resource decline is never read as invalid: the
  opt-in parse budget's per-element form, and, at a door that parses a stored
  token's script, the always-on `Error::ScriptResourceLimit` of a script past
  the parser's chunk budget. The same gap sat in
  two sibling places found by the class sweep: the lookup resolver's two
  reputation arms (the query merge and the discovery tracker read) kept a
  decline neutral by an explicit two-variant list omitting the per-element form,
  so an injected facilitator answering it recorded a host or tracker failure
  where a resource decline leaves reputation untouched; and the registry's
  `list_own_registry_entries` read the one aggregated BEEF shared by every
  listed record and dropped a parse-budget decline reading it to an empty
  listing, where that BEEF carries every record's token, so a decline leaves
  them all unreadable and an empty listing reads the decline as absent.
- **What changed.** `decline_or` keys on `Error::is_decline`, so every decline
  class is kept and a variant added to `Error` is covered by construction (the
  `classed!` match in `is_decline` already fails the build, E0004, until a new
  variant is classed). A new crate-private `Error::surface_decline` names the
  whole-answer read, where one read gives the scripts of many of an answer's
  items: the value as `Ok(Some)`, a decline surfaced as `Err`, and `Ok(None)`
  only where the read refused for a reason that leaves those items simply
  unread; a decline is never read as absent, because one such read covers many
  items. The local store listing (the inline form #1601 landed) and the
  registry listing both read the one aggregated BEEF through it, so each answers
  a parse-budget decline reading it as the listing's error. The two reputation
  arms key on `Error::is_decline`, the request-rejection arm
  (`Error::OverlayLookupRejected`, neutral for a different reason) kept as its
  own arm. `tests/arch_bundle_decline_kept_1390.rs`, the lexical census of every
  bundle-read door, learns `surface_decline` as the named whole-answer surfacing
  beside the per-item `read_or_skip`.
- **Pinned by.** `decline_or_keeps_both_budget_variants_1606`,
  `surface_decline_surfaces_both_budget_variants_1606`,
  `the_two_doors_agree_with_the_oracle_1606` and `surface_decline_wraps_a_value_1606`
  (`src/error/decline.rs`): the two keeping doors keep both budget-decline
  variants, and a hand-written truth table over the variants these doors meet,
  independent of `is_decline`'s own match, holds both doors and `is_decline`
  itself variant by variant. `listed_beef_read_surfaces_a_parse_budget_decline_1390`
  (`src/registry/authenticate_tests.rs`): the registry listing's one aggregated
  BEEF read surfaces the decline for a per-parse and a per-element budget both,
  never an empty listing, an honest BEEF read under either.
  `a_parse_budget_decline_is_reputation_neutral_at_query_and_discovery_1390`
  (`tests/beef_parse_budget_doors_1390.rs`) now drives both budget-decline
  variants through the query and discovery reputation arms. The census pin in
  `tests/arch_bundle_decline_kept_1390.rs` moves to name the two whole-answer
  surfacings. All were red before the change, green after.
  `the_two_doors_agree_with_the_oracle_1606` also pins the table's row count
  and that a decline row and a refusal row both stand in it, so a table left
  empty or short fails rather than walking nothing.
  `tests/lookup_decline_neutral_merge_1606.rs` pins the query merge's two arms
  over a scripted facilitator: a plain error backs its host off, a resource
  decline leaves the host untouched.
- **Migration.** No public item, wire byte or signed text moves, the helpers
  are crate-private, and a valid token reads as before. One error class moves on
  a plain reader's path, with no opt-in budget set: where a stored token's
  script passes the script parser's chunk budget (32,000,000 bytes, in force on
  every read), `LocalKVStore`'s `get`, `get_entry`, `set`, `batch_get`,
  `batch_set` and `has`, and the contacts manager's save, update and removal,
  now answer `Error::ScriptResourceLimit` where they answered
  `Error::KvStoreLocalError` or `Error::IdentityError`. A decline is not a
  corrupt output or a failed authentication, so these doors now keep it as
  `remove` and `batch_remove` already did. `list_own_registry_entries` answers
  `Error::BeefResourceLimit` or `Error::BeefElementResourceLimit` where it
  returned an empty list, but only when a caller sets a bounded `BeefParseBudget`
  on the registry config (the default is unbounded).
