//! Is a node running the build in this tree?
//!
//! The rule the build-identity tests apply (`tests/smoke.rs`), kept here as a
//! pure function so it is unit-tested on any machine rather than only on the
//! rig. Boards and `[[host]]` nodes share it: a board's firmware and a host's
//! `wayfinder-tap-static` both answer `GetNodeInfo` with a `BuildInfo`, and the
//! question asked of each is the same.
//!
//! A green answer has to mean "this node runs this code", so every way the two
//! identities can compare equal without proving that is refused rather than
//! passed:
//!
//! - **a dirty build on either side**: `git describe --dirty` (and Nix's
//!   `dirtyShortRev`) yields the same string for every edit of a commit;
//! - **an unknown identity on either side**: a build that could not say what it
//!   is reports `unknown`, and two of those are equal and prove nothing;
//! - **no `BuildInfo` at all**: the node predates build provenance, so it is
//!   certainly not this tree.

use wayfinder_protos::wayfinder::v1alpha::BuildInfo;

/// A build's identity, as this crate compares it: the half of [`BuildInfo`]
/// that both sides of the comparison have.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Identity<'a> {
    /// The display identity (`git describe`, or the flake's short revision).
    pub version: &'a str,
    /// The short commit hash, or `unknown`.
    pub commit: &'a str,
    /// Whether the build was of a modified tree.
    pub dirty: bool,
}

impl Identity<'static> {
    /// The build of this checkout: the harness binary's own identity, which is
    /// what a node is expected to match.
    pub const THIS_TREE: Identity<'static> = Identity {
        version: wayfinder_version::VERSION,
        commit: wayfinder_version::COMMIT,
        dirty: wayfinder_version::DIRTY,
    };
}

/// Why a node's build cannot be shown to be this tree's.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum BuildMismatch {
    /// The node sent no `BuildInfo`: it predates build provenance.
    #[error(
        "node {role:?} reports no build at all: its software predates build \
         provenance, so it is certainly not this tree"
    )]
    NotReported {
        /// The node's inventory role.
        role: String,
    },
    /// One side is a modified tree, so equal version strings prove nothing.
    #[error(
        "node {role:?} reports {node} and this tree is {this}: at least one is a \
         modified tree, so matching version strings would prove nothing about \
         whether the node runs this code. Commit, reinstall, then re-run."
    )]
    Dirty {
        /// The node's inventory role.
        role: String,
        /// The node's reported version.
        node: String,
        /// This tree's version.
        this: String,
    },
    /// One side could not say what build it is, so equality proves nothing.
    #[error(
        "node {role:?} reports {node} and this tree is {this}: at least one build \
         could not determine its identity, so the two cannot be compared"
    )]
    Unknown {
        /// The node's inventory role.
        role: String,
        /// The node's reported version.
        node: String,
        /// This tree's version.
        this: String,
    },
    /// Both are clean, known builds, and they differ.
    #[error(
        "node {role:?} is running {node} but this tree is {this}: reinstall it, \
         or stop trusting this run, since every other assertion here is about \
         software that is not the code under test"
    )]
    Different {
        /// The node's inventory role.
        role: String,
        /// The node's reported version and commit.
        node: String,
        /// This tree's version and commit.
        this: String,
    },
}

/// Check that the node playing `role`, which reported `reported`, runs the
/// build `this` describes.
///
/// `Ok` only when both builds are clean, both know their identity, and the
/// versions are equal. Every other case is an error naming which rule refused
/// it, so a red run says what to do next (reinstall, commit, or rebuild with
/// an identity).
pub fn check(
    role: &str,
    reported: Option<&BuildInfo>,
    this: &Identity<'_>,
) -> Result<(), BuildMismatch> {
    use wayfinder_version::resolve::UNKNOWN;

    let Some(node) = reported else {
        return Err(BuildMismatch::NotReported {
            role: role.to_string(),
        });
    };
    // Unknown first: an unknown build cannot be clean or dirty in any sense
    // that matters, and "rebuild with an identity" is the fix to name.
    if node.version == UNKNOWN || this.version == UNKNOWN {
        return Err(BuildMismatch::Unknown {
            role: role.to_string(),
            node: node.version.clone(),
            this: this.version.to_string(),
        });
    }
    if node.dirty || this.dirty {
        return Err(BuildMismatch::Dirty {
            role: role.to_string(),
            node: node.version.clone(),
            this: this.version.to_string(),
        });
    }
    if node.version != this.version {
        return Err(BuildMismatch::Different {
            role: role.to_string(),
            node: format!("{} ({})", node.version, node.commit),
            this: format!("{} ({})", this.version, this.commit),
        });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use wayfinder_version::resolve::UNKNOWN;

    const CLEAN: Identity<'static> = Identity {
        version: "dde4f93",
        commit: "dde4f93",
        dirty: false,
    };

    fn reported(version: &str, commit: &str, dirty: bool) -> BuildInfo {
        BuildInfo {
            version: version.to_string(),
            commit: commit.to_string(),
            dirty,
            ..Default::default()
        }
    }

    /// The one green case: the same clean, known build on both sides.
    #[test]
    fn the_same_clean_build_matches() {
        let info = reported("dde4f93", "dde4f93", false);
        assert_eq!(check("gateway", Some(&info), &CLEAN), Ok(()));
    }

    /// A node with no `BuildInfo` is refused, naming the role.
    #[test]
    fn no_build_info_is_not_this_tree() {
        let err = check("gateway", None, &CLEAN).unwrap_err();
        assert!(matches!(err, BuildMismatch::NotReported { .. }), "{err:?}");
        assert!(err.to_string().contains("\"gateway\""), "{err}");
    }

    /// A different clean build is a mismatch.
    #[test]
    fn a_different_commit_is_a_mismatch() {
        let info = reported("16e1b84", "16e1b84", false);
        let err = check("gateway", Some(&info), &CLEAN).unwrap_err();
        assert!(matches!(err, BuildMismatch::Different { .. }), "{err:?}");
        assert!(err.to_string().contains("16e1b84"), "{err}");
    }

    /// A dirty node is refused even when its version string equals this
    /// tree's: every edit of a commit reports the same string.
    #[test]
    fn a_dirty_node_is_refused_even_when_equal() {
        let this = Identity {
            version: "dde4f93-dirty",
            commit: "dde4f93",
            dirty: false,
        };
        let info = reported("dde4f93-dirty", "dde4f93", true);
        let err = check("gateway", Some(&info), &this).unwrap_err();
        assert!(matches!(err, BuildMismatch::Dirty { .. }), "{err:?}");
    }

    /// A dirty tree on this side is refused the same way.
    #[test]
    fn a_dirty_tree_here_is_refused_even_when_equal() {
        let this = Identity {
            dirty: true,
            ..CLEAN
        };
        let info = reported("dde4f93", "dde4f93", false);
        let err = check("gateway", Some(&info), &this).unwrap_err();
        assert!(matches!(err, BuildMismatch::Dirty { .. }), "{err:?}");
    }

    /// Two builds that could not name themselves are equal strings and
    /// prove nothing: a tarball build here and a node built the same way
    /// would otherwise pass.
    #[test]
    fn two_unknown_builds_do_not_match() {
        let this = Identity {
            version: UNKNOWN,
            commit: UNKNOWN,
            dirty: false,
        };
        let info = reported(UNKNOWN, UNKNOWN, false);
        let err = check("gateway", Some(&info), &this).unwrap_err();
        assert!(matches!(err, BuildMismatch::Unknown { .. }), "{err:?}");
    }

    /// An unknown node against a known tree is refused as unknown rather
    /// than reported as a plain difference, so the fix it names is right.
    #[test]
    fn an_unknown_node_is_unknown_not_different() {
        let info = reported(UNKNOWN, UNKNOWN, false);
        let err = check("gateway", Some(&info), &CLEAN).unwrap_err();
        assert!(matches!(err, BuildMismatch::Unknown { .. }), "{err:?}");
    }
}
