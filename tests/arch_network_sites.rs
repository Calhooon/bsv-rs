//! Network clients live at transport boundaries. See docs/ARCH-RULES.md.
#![allow(clippy::expect_used, clippy::panic)] // Source reads are test assertions.

mod arch_support;

use arch_support::rules;

const HOMES: &[&str] = &[
    "src/wallet/substrates/",
    "src/auth/transports/",
    "src/transaction/broadcasters/",
    "src/transaction/chain_trackers/",
    // The idle-gap bound of an HTTP exchange (#1162): the one piece of the
    // storage uploader's and the auth fallback's I/O they share, so a home of
    // its own (it holds no client; it sends what it is handed).
    "src/util/idle_gap",
];

// The overlay's concrete SHIP/SLAP adapters are a fifth home. Resolver,
// reputation, retry and historian code do not gain permission to hold clients.
const OVERLAY_HOME: &str = "src/overlay/facilitators.rs";

// The shared outward-request client builder (bsv-rs#1244): the one place the
// crate's outward doors are given a client that follows no redirect. It is a
// transport boundary of its own, so its client construction lives here; the
// doors call it instead of building a client each.
const BUILDER_HOME: &str = "src/outward_client.rs";

// These existing adapters predate the boundary. Each line has its own ceiling;
// the exception does not permit another client in the same file (#87).
const ALLOWED: &[(&str, &str, usize)] = &[
    // #843dforeign: `AuthFetch::with_client`'s parameter names the caller's
    // own client by its type, where the public alias `NativeFetchClient`
    // named it until then; the client is handed to the transport home as
    // given and held under the crate-private alias. One parameter, no client
    // built or used here.
    (
        "src/auth/clients/auth_fetch.rs",
        "client: reqwest::Client,",
        1,
    ),
    // The downloader builds its client through the shared builder (bsv-rs#1244);
    // its connect and total bounds are added before `build`. One return type
    // names the client here (#1162).
    (
        "src/storage/downloader.rs",
        ") -> Result<reqwest::Client> {",
        1,
    ),
    // `try_hosts` and `try_download` each take the client by reference
    // (bsv-rs#1244); neither builds one.
    ("src/storage/downloader.rs", "client: &reqwest::Client,", 2),
    // The storage uploader and the live fee policy build their client through
    // the shared builder (bsv-rs#1244); only their struct field names the type
    // here, and the uploader's builder returns it with the connect and total
    // bounds added before `build` (#1162). Its exchanges go through
    // `src/util/idle_gap.rs`, a home.
    ("src/storage/uploader.rs", "client: reqwest::Client,", 1),
    ("src/storage/uploader.rs", ") -> reqwest::Client {", 1),
    (
        "src/transaction/fee_models/live_policy.rs",
        "client: reqwest::Client,",
        1,
    ),
];

fn is_client_name(name: &str) -> bool {
    matches!(
        name,
        "reqwest"
            | "tokio_tungstenite"
            | "tungstenite"
            | "hyper"
            | "hyper_util"
            | "ureq"
            | "surf"
            | "isahc"
            | "awc"
            | "attohttpc"
            | "curl"
            | "reqwless"
            | "wreq"
            | "gloo_net"
            | "reqwasm"
            | "web_sys"
            | "TcpStream"
            | "TcpSocket"
            | "UdpSocket"
            | "WebSocket"
            | "WebSocketStream"
            | "Fetch"
            | "HttpClient"
            | "SocketClient"
    )
}

#[test]
fn network_clients_stay_in_their_homes() {
    let mut sites = Vec::new();
    for source in arch_support::sources() {
        if source.path == OVERLAY_HOME
            || source.path == BUILDER_HOME
            || HOMES.iter().any(|home| source.path.starts_with(home))
        {
            continue;
        }
        for token in source.tokens() {
            if !token.literal && is_client_name(token.text) {
                sites.push((
                    source.path.clone(),
                    token.line,
                    source.line(token.line).to_owned(),
                ));
            }
        }
    }
    arch_support::check_sites("network client outside a transport home", &sites, ALLOWED);
    println!("network exceptions: {} sites", sites.len());
}

// The outward doors that moved to the shared no-redirect builder (bsv-rs#1244):
// each must build its client through `crate::outward_client`, never a bare
// `reqwest::Client::new()` (which follows redirects) or `reqwest::Client::builder()`
// (which may omit the redirect policy). This holds the redirect-refusal class by
// a CI machine, not by hand per door (root CLAUDE.md rule 11). The auth and
// wallet transports are not here: they keep their own `Policy::none` builders
// (bsv-rs#1244).
const SHARED_BUILDER_HOMES: &[&str] = &[
    "src/transaction/broadcasters/",
    "src/transaction/chain_trackers/",
    "src/transaction/fee_models/live_policy.rs",
    "src/overlay/facilitators.rs",
    "src/storage/downloader.rs",
    "src/storage/uploader.rs",
];

#[test]
fn shared_builder_doors_build_no_client_of_their_own() {
    let mut sites = Vec::new();
    for source in arch_support::sources() {
        if !SHARED_BUILDER_HOMES
            .iter()
            .any(|home| source.path == *home || source.path.starts_with(home))
        {
            continue;
        }
        let tokens = source.tokens();
        for (i, token) in tokens.iter().enumerate() {
            // A `Client::new(` or `Client::builder(` call, however it is
            // pathed (`reqwest::Client::new()` or an imported `Client::new()`).
            if token.text == "Client"
                && tokens.get(i + 1).is_some_and(|t| t.text == "::")
                && tokens
                    .get(i + 2)
                    .is_some_and(|t| matches!(t.text, "new" | "builder"))
                && tokens.get(i + 3).is_some_and(|t| t.text == "(")
            {
                sites.push((
                    source.path.clone(),
                    token.line,
                    source.line(token.line).to_owned(),
                ));
            }
        }
    }
    arch_support::check_sites(
        "outward door builds its own client instead of the shared no-redirect builder",
        &sites,
        &[],
    );
    println!(
        "shared-builder doors checked: {} homes",
        SHARED_BUILDER_HOMES.len()
    );
}

// The secure-default public-address class (bsv-rs#1244): the overlay lookup and
// broadcast facilitators and the storage downloader and uploader select their
// client by `allow_http`, and on the secure branch each must reach the
// address-checking client (`public_outward_client` / `public_outward_client_builder`),
// never the plain `outward_client` alone, so a future overlay or storage door
// cannot silently omit the resolved-address check (root CLAUDE.md rule 11). The
// broadcasters, chain trackers and live fee policy talk to a configured host
// and carry the redirect rule alone (the reference's `FetchHttpClient`), so
// they are not here.
const PUBLIC_ADDRESS_DOORS: &[&str] = &[
    "src/overlay/facilitators.rs",
    "src/storage/downloader.rs",
    "src/storage/uploader.rs",
];

#[test]
fn public_address_doors_reach_the_address_checking_client() {
    let sources = arch_support::sources();
    for door in PUBLIC_ADDRESS_DOORS {
        let source = sources
            .iter()
            .find(|s| s.path == *door)
            .unwrap_or_else(|| panic!("{door} is a source file"));
        let reaches = source.raw_tokens().iter().any(|token| {
            !token.literal
                && matches!(
                    token.text,
                    "public_outward_client"
                        | "public_outward_client_builder"
                        | "public_outward_client_over"
                )
        });
        assert!(
            reaches,
            "{door}: a secure-default door must reach the address-checking client \
             (public_outward_client / public_outward_client_builder), not only the \
             plain outward_client"
        );
    }
    println!(
        "public-address doors checked: {} doors",
        PUBLIC_ADDRESS_DOORS.len()
    );
}

#[test]
fn imports_aliases_and_socket_types_are_client_sites() {
    for text in [
        "use reqwest as wire;",
        "use reqwest::{Client as Wire};",
        "use std::net::TcpStream;",
        "web_sys::window().fetch_with_str(path);",
    ] {
        assert!(arch_support::code_tokens(text, false)
            .iter()
            .any(|token| !token.literal && is_client_name(token.text)));
    }
}

/// The first row, home or count where section 1 of `docs/ARCH-RULES.md` differs from this
/// test: the homes it lists (`HOMES`, then the overlay's and the builder's), its table (`ALLOWED`
/// summed by file, in the order each file first appears) and the count of sites and files it
/// states, or `None`.
fn first_differing_rules_row(rules: &str) -> Option<String> {
    let section = rules::section(rules, "1.");
    let homes: Vec<String> = HOMES
        .iter()
        .chain([&OVERLAY_HOME, &BUILDER_HOME])
        .map(|home| (*home).to_owned())
        .collect();
    let listed: Vec<String> = section
        .lines()
        .filter_map(|line| line.strip_prefix("- `"))
        .filter_map(|rest| rest.split('`').next())
        .map(str::to_owned)
        .collect();
    let sums = rules::sums_by_file(ALLOWED.iter().map(|(file, _, ceiling)| (*file, *ceiling)));
    let held: Vec<String> = sums
        .iter()
        .map(|(file, sum)| format!("{file} {sum}"))
        .collect();
    let total: usize = sums.iter().map(|(_, sum)| sum).sum();
    let count = format!("**{total} sites in {} files**", sums.len());
    rules::first_differing_row("1.", &listed, &homes)
        .or_else(|| rules::first_differing_row("1.", &rules::row_pairs(section), &held))
        .or_else(|| rules::first_missing_phrase("1.", section, &[count]))
}

#[test]
fn the_rules_table_of_client_sites_equals_the_tests() {
    assert_eq!(first_differing_rules_row(&rules::document()), None);
}

#[test]
fn a_rules_row_that_differs_from_the_client_sites_is_named() {
    let rules = rules::document();
    let row = "| `src/storage/uploader.rs` | 2 |";
    assert!(rules.contains(row), "the plant found no uploader row");
    let changed = rules.replacen(row, "| `src/storage/uploader.rs` | 4 |", 1);
    assert_eq!(
        first_differing_rules_row(&changed).as_deref(),
        Some("docs/ARCH-RULES.md section 1, row 3: the document reads src/storage/uploader.rs 4, the test holds src/storage/uploader.rs 2")
    );
    let home = "- `src/auth/transports/`";
    assert!(rules.contains(home), "the plant found no transports home");
    let gone = rules.replacen(&format!("{home}\n"), "", 1);
    assert_eq!(
        first_differing_rules_row(&gone).as_deref(),
        Some("docs/ARCH-RULES.md section 1, row 2: the document reads src/transaction/broadcasters/, the test holds src/auth/transports/")
    );
}
