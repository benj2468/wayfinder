//! The entry point a hardware test starts from: the inventory, and the
//! skip-or-run decision it implies.
//!
//! The whole shape of this type is design 21 §4.3's rule — *a role the
//! inventory does not name is a skip with a stated reason, never a failure* —
//! made hard to get wrong. [`Rig::board`] returns an `Option`, so the natural
//! way to write a test is also the correct one:
//!
//! ```ignore
//! let Some(board) = rig.board("alpha") else { return Ok(()) };
//! ```
//!
//! A broken inventory still fails, because that comes back from
//! [`Rig::load`] as an error before any role is asked for.

use crate::board::Board;
use crate::inventory::BoardKind;
use crate::inventory::HostSpec;
use crate::inventory::Inventory;
use crate::inventory::InventoryError;
use crate::inventory::Missing;
use crate::node::Node;
use crate::radio::Radio;

/// The boards this machine has, and how tests reach them.
#[derive(Debug, Clone)]
pub struct Rig {
    inventory: Inventory,
}

impl Rig {
    /// Load the inventory: the file `WAYFINDER_HIL_CONFIG` names, or
    /// `hil.toml` found by searching the working directory and its ancestors.
    ///
    /// Errors only on a *broken* inventory. An absent one loads clean and
    /// empty, so every test skips.
    pub fn load() -> Result<Rig, InventoryError> {
        Ok(Rig {
            inventory: Inventory::load()?,
        })
    }

    /// Build a rig around an inventory already in hand, for a test of the
    /// harness itself.
    pub fn with_inventory(inventory: Inventory) -> Rig {
        Rig { inventory }
    }

    /// The board playing `role`, or `None` — having printed why.
    ///
    /// The reason goes to stderr rather than into the returned value because
    /// the caller's next move is `return Ok(())`: a skip that says nothing is
    /// indistinguishable from a test that passed, and the difference is exactly
    /// what an operator needs when `just hil` reports everything green on a
    /// machine with nothing plugged in.
    pub fn board(&self, role: &str) -> Option<Board> {
        match self.require(role) {
            Ok(board) => Some(board),
            Err(missing) => {
                eprintln!("SKIP: {missing}");
                None
            }
        }
    }

    /// The board playing `role`, or [`Missing`] — printing nothing.
    ///
    /// For a caller that *asked* for a board rather than one that can do
    /// without: a deliberate command finding no board has failed at the thing
    /// it was told to do, and should say so once rather than print a skip line
    /// and then contradict it with an error.
    pub fn require(&self, role: &str) -> Result<Board, Missing> {
        self.inventory
            .board(role)
            .map(|spec| Board::new(spec.clone()))
            .map_err(|missing| missing.clone())
    }

    /// Every board of any of `kinds`, or none — having printed why.
    ///
    /// The kind-shaped [`board`](Self::board): an empty answer has already
    /// printed its `SKIP:` line, so the caller's loop over it running zero
    /// times is a stated skip, never a silent pass.
    pub fn boards_of_kind(&self, kinds: &[BoardKind]) -> Vec<Board> {
        match self.inventory.boards_of_kind(kinds) {
            Ok(specs) => specs.into_iter().cloned().map(Board::new).collect(),
            Err(missing) => {
                eprintln!("SKIP: {missing}");
                Vec::new()
            }
        }
    }

    /// The board playing `role`, if the harness can cut its power — or
    /// `None`, having printed why, as [`board`](Self::board) does.
    ///
    /// For a test of what survives a power loss. A board that is attached but
    /// has no `power` table is a skip naming `power`, **never** the board
    /// handed back to be reset instead (design 43 §4.5): the two are different
    /// experiments, and the substitution would let a power test pass on a rig
    /// with no hub.
    pub fn powered(&self, role: &str) -> Option<Board> {
        match self.require_powered(role) {
            Ok(board) => Some(board),
            Err(missing) => {
                eprintln!("SKIP: {missing}");
                None
            }
        }
    }

    /// [`powered`](Self::powered), returning the [`Missing`] rather than
    /// printing it, as [`require`](Self::require) is to [`board`](Self::board).
    pub fn require_powered(&self, role: &str) -> Result<Board, Missing> {
        self.inventory
            .powered_board(role)
            .map(|(spec, _)| Board::new(spec.clone()))
    }

    /// The radio module playing `role`, or `None` — having printed why, as
    /// [`board`](Self::board) does.
    pub fn radio(&self, role: &str) -> Option<Radio> {
        match self.inventory.radio(role) {
            Ok(spec) => Some(Radio::new(spec.clone())),
            Err(missing) => {
                eprintln!("SKIP: {missing}");
                None
            }
        }
    }

    /// Attach to the board or Linux host playing `role`, or `None` — having
    /// said why.
    ///
    /// A board is reached over its USB management port and a host over TLS
    /// ([`Node::attach_host`]); a test names the role and does not choose.
    ///
    /// The whole preamble of a hardware test, in one line:
    ///
    /// ```ignore
    /// let Some(mut node) = Rig::load()?.attach("alpha").await? else {
    ///     return Ok(());
    /// };
    /// ```
    ///
    /// A test that needs the [`Board`] itself — to reset it, or to re-attach
    /// repeatedly — goes through [`board`](Self::board) and
    /// [`Node::attach`] instead, since the board outlives any one connection
    /// to it.
    pub async fn attach(&self, role: &str) -> anyhow::Result<Option<Node>> {
        // A role is unique across tables (the inventory refuses otherwise), so
        // trying the host table first cannot shadow a board.
        if let Ok(host) = self.inventory.host(role) {
            return Ok(Some(Node::attach_host(host).await?));
        }
        let Some(board) = self.board(role) else {
            return Ok(None);
        };
        Ok(Some(Node::attach(&board).await?))
    }

    /// The Linux host playing `role`, or `None` — having printed why, as
    /// [`board`](Self::board) does.
    pub fn host(&self, role: &str) -> Option<HostSpec> {
        match self.inventory.host(role) {
            Ok(spec) => Some(spec.clone()),
            Err(missing) => {
                eprintln!("SKIP: {missing}");
                None
            }
        }
    }

    /// Every board the inventory names.
    pub fn boards(&self) -> Vec<Board> {
        self.inventory
            .boards()
            .iter()
            .cloned()
            .map(Board::new)
            .collect()
    }

    /// Every board whose firmware serves no management API
    /// ([`BoardKind::has_management_port`]), in file order.
    ///
    /// Rig health cannot ask these anything, so it checks the one thing it
    /// can: that the board's USB serial enumerates. A board that fell off the
    /// hub is then a rig fault at the health step, rather than a failure of
    /// whichever test first reached for it.
    pub fn unmanaged_boards(&self) -> Vec<Board> {
        self.boards()
            .into_iter()
            .filter(|b| !b.spec().kind.has_management_port())
            .collect()
    }

    /// The role of every node the inventory names: each `[[board]]` whose
    /// firmware serves a management API, then each `[[host]]`, in file order —
    /// everything [`attach`](Self::attach) can reach over one.
    ///
    /// Rig health (design 43 §4.7 step 1) walks this, not
    /// [`boards`](Self::boards): an inventoried host that does not answer is a
    /// rig fault, and left out of the health step it would surface later as a
    /// failure of whichever test first attached it. `[[radio]]` modules are
    /// not nodes and have no management API, so they are not here, and nor is
    /// a board without one ([`BoardKind::has_management_port`]): rig health
    /// checks those through [`unmanaged_boards`](Self::unmanaged_boards).
    pub fn node_roles(&self) -> Vec<String> {
        self.inventory
            .boards()
            .iter()
            .filter(|b| b.kind.has_management_port())
            .map(|b| b.role.clone())
            .chain(self.inventory.hosts().iter().map(|h| h.role.clone()))
            .collect()
    }

    /// The inventory behind this rig.
    pub fn inventory(&self) -> &Inventory {
        &self.inventory
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::Path;

    /// A rig with no boards has no board for any role, which is the
    /// `return Ok(())` path every hardware test takes on a machine with nothing
    /// attached.
    ///
    /// Asserted through `require` rather than `board`: the two agree, and
    /// `board`'s side effect is a `SKIP:` line on stderr, which under
    /// `success-output = "immediate"` would appear in `just hil`'s output as
    /// though a *hardware* test had skipped.
    #[test]
    fn an_empty_rig_has_no_board_for_any_role() {
        let rig = Rig::with_inventory(Inventory::empty());
        assert!(rig.require("alpha").is_err());
        assert!(rig.boards().is_empty());
    }

    /// A rig that has the board hands back a `Board` carrying its spec.
    #[test]
    fn a_named_role_yields_its_board() {
        let inventory = Inventory::parse(
            r#"
[[board]]
role  = "alpha"
kind  = "nrf52840-dk"
probe = "001050288335"
usb   = "F4CE3684A1B2"
"#,
            Path::new("hil.toml"),
        )
        .unwrap();

        let rig = Rig::with_inventory(inventory);
        let board = rig.require("alpha").expect("alpha is in the inventory");
        assert_eq!(board.role(), "alpha");
        assert_eq!(board.spec().usb, "F4CE3684A1B2");

        let missing = rig
            .require("beta")
            .expect_err("beta is not in the inventory");
        assert_eq!(missing.role, "beta");
        assert!(missing.known.contains("alpha"), "{missing}");
    }

    fn with_host() -> Rig {
        Rig::with_inventory(
            Inventory::parse(
                r#"
[[board]]
role = "dongle"
kind = "nrf52840-dongle"
usb  = "CD1F4A0099EE"

[[host]]
role     = "gateway"
address  = "127.0.0.1:9"
deploy   = "root@127.0.0.1"
identity = "/nonexistent/hil-rig/identity.seed"
"#,
                Path::new("hil.toml"),
            )
            .unwrap(),
        )
    }

    /// A host is found by its role, and is not a board.
    #[test]
    fn a_host_role_yields_its_host() {
        let rig = with_host();
        let host = rig.host("gateway").expect("gateway is in the inventory");
        assert_eq!(host.address, "127.0.0.1:9");
        assert!(rig.require("gateway").is_err(), "a host is not a board");
    }

    /// Rig health must reach a host as well as a board: `node_roles` names
    /// both, boards first, and an empty rig names nothing.
    #[test]
    fn node_roles_name_every_board_and_host() {
        assert_eq!(with_host().node_roles(), ["dongle", "gateway"]);
        assert!(
            Rig::with_inventory(Inventory::empty())
                .node_roles()
                .is_empty()
        );
    }

    fn with_wl55() -> Rig {
        Rig::with_inventory(
            Inventory::parse(
                r#"
[[board]]
role = "dongle"
kind = "nrf52840-dongle"
usb  = "CD1F4A0099EE"

[[board]]
role  = "wl55"
kind  = "stm32wl55-nucleo"
probe = "003900314142500E20353451"
usb   = "003900314142500E20353451"
"#,
                Path::new("hil.toml"),
            )
            .unwrap(),
        )
    }

    /// A board whose firmware serves no management API is not a node rig
    /// health can attach: naming it there fails every job that inventories
    /// a WL55 relay, a rig fault reported against a board that is fine.
    #[test]
    fn node_roles_leave_out_a_board_with_no_management_port() {
        assert_eq!(with_wl55().node_roles(), ["dongle"]);
    }

    /// ...but it is still checked for presence, so a WL55 that fell off the
    /// hub is a rig fault at the health step, not a failure of the first
    /// test that reaches for it.
    #[test]
    fn unmanaged_boards_name_only_the_boards_with_no_management_port() {
        let roles: Vec<String> = with_wl55()
            .unmanaged_boards()
            .iter()
            .map(|b| b.role().to_string())
            .collect();
        assert_eq!(roles, ["wl55"]);
        assert!(with_host().unmanaged_boards().is_empty());
    }

    /// A rig with only a host still has a node to check: an inventory naming
    /// no boards must not make the health step skip a host it names.
    #[test]
    fn a_host_only_rig_has_a_node_to_check() {
        let rig = Rig::with_inventory(
            Inventory::parse(
                r#"
[[host]]
role     = "gateway"
address  = "127.0.0.1:9"
deploy   = "root@127.0.0.1"
identity = "/nonexistent/hil-rig/identity.seed"
"#,
                Path::new("hil.toml"),
            )
            .unwrap(),
        );
        assert!(rig.boards().is_empty());
        assert_eq!(rig.node_roles(), ["gateway"]);
    }

    /// `attach` takes a role, not a kind of device: a test naming a host's
    /// role is attached over TLS rather than skipped for want of a board.
    ///
    /// Seen through the credential: the identity file does not exist, so
    /// reaching the TLS attach is an error naming it, where the board path
    /// would have been a silent `Ok(None)`.
    #[tokio::test]
    async fn attach_reaches_a_host_by_its_role() {
        let err = with_host().attach("gateway").await.err();
        let err = err.expect("a host role must not be skipped as a missing board");
        assert!(format!("{err:#}").contains("identity.seed"), "{err:#}");
    }

    /// Design 43 §10: asking for power on a board with no `power` entry is a
    /// [`Missing`] naming `power`, never a reset -- the board exists and could
    /// be reset, and handing it back would let a power-loss test pass on a rig
    /// that never cut power.
    #[test]
    fn asking_for_power_on_a_board_without_it_is_a_skip_naming_power() {
        let rig = Rig::with_inventory(
            Inventory::parse(
                r#"
[[board]]
role  = "alpha"
kind  = "nrf52840-dk"
probe = "001050288335"
usb   = "F4CE3684A1B2"

[[board]]
role  = "beta"
kind  = "nrf52840-dk"
probe = "001050288336"
usb   = "F4CE3684A1B3"
power = { hub = "1-1.4", port = 2 }
"#,
                Path::new("hil.toml"),
            )
            .unwrap(),
        );

        let missing = rig
            .require_powered("alpha")
            .expect_err("alpha has no power entry");
        assert!(missing.to_string().contains("`power`"), "{missing}");
        assert!(rig.require("alpha").is_ok(), "alpha is still a board");

        let beta = rig.require_powered("beta").expect("beta is switchable");
        assert_eq!(beta.role(), "beta");
    }
}
