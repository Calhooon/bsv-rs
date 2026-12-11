### Fixed: the key-value store's reads hold each value to the reference's read rule (#1601)

- **What was wrong.** The local store's single-key read refuses a stored value
  that is not UTF-8 text of 1 byte to 1 MiB (`"The encoded data was not valid
  for encoding utf-8"`, `"KVStore value has an invalid length"`), as the
  reference's only read door does (`validateKVStoreValue(toUTF8Strict(..))`,
  `ts-stack@edf6e03` `LocalKVStore.ts:366,368`, `kvStoreTokenValidation.ts:49-54`),
  but its decoder did not drop a leading byte-order mark the reference's
  `toUTF8Strict` drops before it measures the value. Two other reads of a
  stored value did not hold the rule. The local convenience listing (`list`,
  and `keys` and `clear` through it) read a five- or six-field token the local
  store never writes, so it returned nothing for the store's own values; where
  it did read a value it decoded it with `String::from_utf8(..).unwrap_or_default()`
  and applied no length bound. It also required a per-output locking script, so
  against a wallet answering `list_outputs` with entire transactions, which
  sends no per-output script and carries it in the aggregated BEEF, it returned
  nothing even for a well-formed token. The global store's history walk read each
  ancestor's value with `String::from_utf8(..)`, keeping an empty value, a
  leading byte-order mark or a value over 1 MiB. The reads of the one value
  could drift.
- **What changed.** One function holds the value rule for the local reads,
  `validated_value`: it takes the value bytes (the decrypted plaintext for an
  encrypting store), drops one leading byte-order mark as the reference's
  decoder does, and returns the UTF-8 text when it is 1 byte to 1 MiB, else the
  read door's error. The local single-key read and the convenience listing both
  call it. The listing reads the store's own two-field token (the value then
  the signature, the key the output's one tag), the shape `create_locking_script`
  writes and the single-key read reads, taking the token's script from the
  listed output when the wallet sends one and otherwise from the
  entire-transactions BEEF, as the single-key read reads it, so a wallet
  answering entire transactions is now listed; and it omits an output whose
  value it refuses, as it already omits one whose script, fields or key it
  cannot read. That one aggregated BEEF is read once, only when a listed output
  carries no script of its own, and a parse-budget decline reading it is the
  listing's error (`Error::BeefResourceLimit` or
  `Error::BeefElementResourceLimit`), as the single-key read answers that
  decline: a decline leaves every script-less output unreadable, so answering
  with those outputs missing would read the decline as absent, which a resource
  decline never is.
  The global store's history walk reads each ancestor through the full token
  check (`KVStoreInterpreter::interpret_script`), the reader the store's main
  read already uses, so each history value is held to the same rule. The
  single-key read now drops one leading byte-order mark before it measures the
  value, as the reference's decoder does: a stored value of the mark alone is
  refused as `"KVStore value has an invalid length"`, and a value led by it is
  read without it; every other error text and verdict stays as it was. No public
  item changes.
- **Pinned by.** `a_list_value_that_is_not_valid_text_in_bounds_is_skipped_1601`,
  `a_value_set_through_the_store_is_listed_1601`,
  `a_value_listed_without_a_locking_script_is_read_from_the_beef_1601`,
  `the_listing_accepts_a_value_iff_the_read_rule_accepts_it_1601` and
  `a_listing_whose_beef_exceeds_the_parse_budget_answers_the_decline_1601`
  (`tests/kvstore_list_value_validity_1601.rs`): the listing of crafted
  store-shaped tokens returns a stored value, reads a value from the
  entire-transactions BEEF when the listed output carries no locking script,
  returns only the valid one of a family that includes a value that is not
  UTF-8, one over 1 MiB and one empty once its leading byte-order mark is
  dropped, accepts a value exactly when an independent restatement of the
  read rule accepts it, and answers a parse-budget decline reading the
  aggregated BEEF as the listing's error for a per-parse and a per-element
  budget both. `the_shared_value_check_matches_the_reference_rule_on_known_shapes_1601`
  and `the_shared_value_check_matches_the_reference_rule_on_a_deterministic_sweep_1601`
  (`src/kvstore/local_lookup.rs`) hold the shared check against that independent
  oracle, byte-order-mark shapes among them, over boundary shapes and a
  reproducible sweep, for an encrypting and a plain store both.
  `an_ancestor_whose_value_the_read_rule_refuses_is_left_out_of_the_history_1601`
  (`src/kvstore/global.rs`) holds the history walk to the rule. All were red
  before the change, green after.
- **Migration.** None: no public item, wire byte or signed text moves. The
  local listing now returns the store's own stored values, where it returned
  none; every local read and the global history now refuse a stored value that
  is not UTF-8 text of 1 byte to 1 MiB and drop one leading byte-order mark
  before measuring it, the rule the reference holds on its only read door
  (`validateKVStoreValue(toUTF8Strict(..))`, `ts-stack@edf6e03`
  `LocalKVStore.ts:366,368`).
