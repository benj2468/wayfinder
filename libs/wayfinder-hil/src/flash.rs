//! Flashing every inventoried board with the run's own firmware before the
//! tests (design 43 §4.7 step 3).
//!
//! `smoke::every_board_runs_the_build_in_this_tree` holds a board's firmware to
//! the same commit as the test archive, so a run against firmware someone
//! flashed by hand fails it on every commit but that one (#309). This step
//! closes the gap: the job hands `hil flash` a directory of images built off
//! the rig for the run's commit, and every board gets its image before any
//! test runs.
//!
//! The images come from the same [`FIRMWARE_DIR_ENV`] directory, in the same
//! layout, that [`firmware::build_example`] reads, so the rule there holds
//! here too: **the rig never builds** (design 43 goal 3). A board's node image
//! is `<board crate>/<binary>` beside its `<binary>.env` build record, which
//! is empty because a node image takes no build inputs. An image the directory
//! lacks is an error, never a fall-back to `cargo` and never a quiet skip that
//! leaves a board on stale firmware.
//!
//! The step is split in two so everything but the probe is host-testable:
//! [`plan`] decides what goes on which board from the inventory and the
//! directory alone, and [`Summary`] turns what happened into the job summary
//! and an exit status. `hil flash` runs the plan in between.
//!
//! [`firmware::build_example`]: crate::firmware::build_example

use std::ffi::OsStr;
use std::path::PathBuf;

use crate::firmware::FIRMWARE_DIR_ENV;
use crate::firmware::prebuilt_example;
use crate::inventory::BoardKind;
use crate::inventory::Inventory;

/// One image a board kind's node firmware is made of: a binary of a board
/// crate, named the way the firmware directory names it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NodeImage {
    /// The board crate's directory, relative to the repository root
    /// (`bins/wayfinder-nrf52840`). Its last component is the firmware
    /// directory's subdirectory.
    pub crate_dir: &'static str,
    /// The binary's name, which is also the image's file name.
    pub binary: &'static str,
}

/// The images that make up `kind`'s node firmware, **in the order they are
/// written**.
///
/// An nRF52840 DK runs its application behind the `embassy-boot` bootloader
/// (design 31 §3.1), so it takes two images, bootloader first, as `just
/// flash-nrf52840` writes them. Flashing the application alone onto a blank DK
/// leaves nothing at `0` to boot it.
pub fn node_images(kind: BoardKind) -> &'static [NodeImage] {
    match kind {
        BoardKind::Nrf52840Dk => &[
            NodeImage {
                crate_dir: "bins/wayfinder-nrf52840-boot",
                binary: "wayfinder-nrf52840-boot",
            },
            NodeImage {
                crate_dir: "bins/wayfinder-nrf52840",
                binary: "wayfinder-nrf52840",
            },
        ],
        BoardKind::Nrf52840Dongle => &[NodeImage {
            crate_dir: "bins/wayfinder-nrf52840-dongle",
            binary: "wayfinder-nrf52840-dongle",
        }],
        BoardKind::Stm32wl55Nucleo => &[NodeImage {
            crate_dir: "bins/wayfinder-wl55jc",
            binary: "wayfinder-wl55jc",
        }],
        BoardKind::Esp32s3 => &[NodeImage {
            crate_dir: "bins/wayfinder-esp32s3",
            binary: "wayfinder-esp32s3",
        }],
        BoardKind::Esp32c6 => &[NodeImage {
            crate_dir: "bins/wayfinder-esp32c6",
            binary: "wayfinder-esp32c6",
        }],
        BoardKind::Esp32 => &[NodeImage {
            crate_dir: "bins/wayfinder-esp32",
            binary: "wayfinder-esp32",
        }],
    }
}

/// Why the rig cannot write `kind`'s node firmware, or `None` if it can.
///
/// The one place that decides which kinds [`plan`] writes, [`check_images`]
/// requires, and [`Board::flash_all`] accepts, so the three cannot disagree.
/// Matched exhaustively, so a new kind forces the question.
///
/// - The **dongle** has no probe, and its DFU path is not built (#309).
/// - The **ESPs** keep their durable identity in a partition their
///   `partitions.csv` names, and no write path the rig has shown keeps that
///   table. On the S3 and C6, `probe-rs download` lays out an image with its
///   own default table unless told otherwise; whether it can be made to keep
///   ours, or the rig needs an `espflash` path instead, is something only the
///   rig can show (wf-360). The original ESP32 has no probe, so `espflash`
///   over its bridge is its only path. Until one is shown, each keeps the
///   firmware it has, and the build-identity test still judges it.
///
/// [`Board::flash_all`]: crate::Board::flash_all
pub fn unwritable(kind: BoardKind) -> Option<String> {
    match kind {
        BoardKind::Nrf52840Dk | BoardKind::Stm32wl55Nucleo => None,
        BoardKind::Nrf52840Dongle => Some(format!(
            "a {} has no probe, and the rig has no DFU path to its bootloader \
             yet (#309), so it keeps the firmware it has",
            kind.name()
        )),
        BoardKind::Esp32s3 | BoardKind::Esp32c6 | BoardKind::Esp32 => Some(format!(
            "the rig has no write path for an {} shown to keep its partitions.csv, \
             where its identity lives (wf-360), so it keeps the firmware it has",
            kind.name()
        )),
    }
}

/// What a board kind's node firmware can show, once written, to prove it
/// booted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BootEvidence {
    /// The node image serves the management port, so the board is attached
    /// to and asked for its build: answering is the proof it booted.
    ManagementPort,
    /// The node image serves no management port, so the reset and
    /// [`Board::flash_all`]'s boot check are all the evidence there is. The
    /// board is not attached to: waiting for an answer it cannot give would
    /// report firmware that booted fine as firmware that did not.
    ///
    /// [`Board::flash_all`]: crate::Board::flash_all
    ProbeOnly,
}

/// What `kind`'s node firmware ([`node_images`]) can show to prove it booted.
///
/// The STM32WL55 relay (`bins/wayfinder-wl55jc`) serves no management port
/// yet (#75): it ends in `driver.run()`, not `run_with_mgmt`. Every other
/// node image answers `GetNodeInfo`.
pub fn boot_evidence(kind: BoardKind) -> BootEvidence {
    match kind {
        BoardKind::Nrf52840Dk
        | BoardKind::Nrf52840Dongle
        | BoardKind::Esp32s3
        | BoardKind::Esp32c6
        | BoardKind::Esp32 => BootEvidence::ManagementPort,
        BoardKind::Stm32wl55Nucleo => BootEvidence::ProbeOnly,
    }
}

/// What `hil flash` does once a step's images were written and the board
/// reset cleanly.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AfterWrite {
    /// Attach to the board and ask for its build: a [`Outcome::Flashed`] if
    /// it answers, a [`Outcome::NoAnswer`] if not, or a
    /// [`Outcome::RigFaultAfterWrite`] if the rig failed meanwhile
    /// ([`attach_outcome`]).
    Attach {
        /// The board's role.
        role: String,
        /// The images written.
        images: Vec<PathBuf>,
    },
    /// Nothing more can be learned; this is the board's outcome.
    Done(Outcome),
}

/// What to do with a board whose `images` were written and whose reset and
/// boot check passed, given what its firmware can show ([`boot_evidence`]).
pub fn after_write(role: String, images: Vec<PathBuf>, evidence: BootEvidence) -> AfterWrite {
    match evidence {
        BootEvidence::ManagementPort => AfterWrite::Attach { role, images },
        BootEvidence::ProbeOnly => AfterWrite::Done(Outcome::FlashedNoPort { role, images }),
    }
}

/// What the flash step does with one board.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Step {
    /// Write `images`, in order, then reset the board once.
    Flash {
        /// The board's role in the inventory.
        role: String,
        /// The board's kind.
        kind: BoardKind,
        /// Each image's path with every symlink resolved, so that a firmware
        /// directory built as a farm of links names the store path of what was
        /// flashed (design 43 §4.7 step 6).
        images: Vec<PathBuf>,
        /// How the board shows it booted them ([`boot_evidence`]).
        evidence: BootEvidence,
    },
    /// Leave the board as it is, for `reason`. The summary prints the reason,
    /// and the build-identity test still judges the board's firmware: a skip
    /// here never turns into a pass there.
    Skip {
        /// The board's role in the inventory.
        role: String,
        /// The board's kind.
        kind: BoardKind,
        /// Why the rig cannot flash it, for the summary.
        reason: String,
    },
}

/// Decide what to flash onto each inventoried board, from the firmware
/// directory `dir` (the value of [`FIRMWARE_DIR_ENV`]).
///
/// Errors when `dir` is unset or empty, or when a board the rig can flash has
/// no image (or no build record) there: the job asked for a flash and cannot
/// have one, which is a fault in how the job was assembled. A board the rig
/// has no way to flash ([`unwritable`]) is a [`Step::Skip`] with the reason,
/// whatever the directory holds.
pub fn plan(inventory: &Inventory, dir: Option<&OsStr>) -> anyhow::Result<Vec<Step>> {
    let dir = firmware_dir(dir)?;

    inventory
        .boards()
        .iter()
        .map(|board| {
            let role = board.role.clone();
            let kind = board.kind;
            if let Some(reason) = unwritable(kind) {
                return Ok(Step::Skip { role, kind, reason });
            }
            let images = node_images(kind)
                .iter()
                .map(|image| resolve(dir, image))
                .collect::<anyhow::Result<Vec<_>>>()
                .map_err(|e| anyhow::anyhow!("board {role:?} ({}): {e:#}", kind.name()))?;
            Ok(Step::Flash {
                role,
                kind,
                images,
                evidence: boot_evidence(kind),
            })
        })
        .collect()
}

/// Check that `dir` (the value of [`FIRMWARE_DIR_ENV`]) holds every node
/// image of every board kind the rig can flash, and return them.
///
/// [`plan`] judges a directory against one inventory, so a firmware set that
/// lacks a kind no inventory holds yet passes it, and fails the first job
/// whose inventory adds that board, as a rig fault. This judges it against
/// every kind instead, so the archive's own check (`hil flash --check`, run by
/// `libs/wayfinder-hil/nix/archive-check.nix`) catches the gap off the rig.
/// A kind the rig cannot write ([`unwritable`]) is left out, as [`plan`]
/// skips it.
///
/// Every missing image is named in the error, not only the first.
pub fn check_images(dir: Option<&OsStr>) -> anyhow::Result<Vec<PathBuf>> {
    let dir = firmware_dir(dir)?;
    let mut found = Vec::new();
    let mut missing = Vec::new();
    for kind in BoardKind::ALL
        .into_iter()
        .filter(|&kind| unwritable(kind).is_none())
    {
        for image in node_images(kind) {
            match resolve(dir, image) {
                Ok(path) => found.push(path),
                Err(e) => missing.push(format!("- {}: {e:#}", kind.name())),
            }
        }
    }
    anyhow::ensure!(
        missing.is_empty(),
        "the firmware set lacks images the rig would flash:\n{}",
        missing.join("\n")
    );
    Ok(found)
}

/// The firmware directory, refused when unset or empty.
///
/// `prebuilt_example` refuses an empty value too, but only once it is asked
/// for an image: an inventory of skipped boards would let it through.
fn firmware_dir(dir: Option<&OsStr>) -> anyhow::Result<&OsStr> {
    let dir = dir.ok_or_else(|| {
        anyhow::anyhow!(
            "{FIRMWARE_DIR_ENV} is not set, so there is nothing to flash the boards with"
        )
    })?;
    anyhow::ensure!(
        !dir.is_empty(),
        "{FIRMWARE_DIR_ENV} is set but empty; it must name a directory of prebuilt images"
    );
    Ok(dir)
}

/// `image`'s file in `dir`, with its build record checked, resolved through
/// any links to the store path the summary reports.
fn resolve(dir: &OsStr, image: &NodeImage) -> anyhow::Result<PathBuf> {
    let elf = prebuilt_example(dir, image.crate_dir, image.binary, &[])?;
    std::fs::canonicalize(&elf).map_err(|e| anyhow::anyhow!("resolving {}: {e}", elf.display()))
}

/// What happened to one board in the flash step.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome {
    /// Flashed, and the board then answered its management port reporting
    /// `build`.
    Flashed {
        /// The board's role.
        role: String,
        /// The images written, as [`Step::Flash`] named them.
        images: Vec<PathBuf>,
        /// The version the board reported after booting them, or a note that
        /// it reported none.
        build: String,
    },
    /// Flashed, reset, and past the boot check, on a board whose firmware
    /// serves no management port ([`BootEvidence::ProbeOnly`]). The write is
    /// all that is known: the board cannot report a build, so the summary
    /// says so rather than claiming one.
    FlashedNoPort {
        /// The board's role.
        role: String,
        /// The images written.
        images: Vec<PathBuf>,
    },
    /// Not flashed, for `reason` ([`Step::Skip`]).
    Skipped {
        /// The board's role.
        role: String,
        /// Why.
        reason: String,
    },
    /// Writing an image or resetting the board failed. Nothing about the
    /// firmware was learned: this is the rig's fault (design 43 goal 4).
    FlashFailed {
        /// The board's role.
        role: String,
        /// The probe's error.
        error: String,
    },
    /// The images were written, and the board then never answered its
    /// management port. The flash itself worked, so this is the firmware's
    /// fault until shown otherwise: it is a test failure, not a rig fault.
    NoAnswer {
        /// The board's role.
        role: String,
        /// The images written.
        images: Vec<PathBuf>,
        /// The attach error.
        error: String,
    },
    /// The images were written, but attaching to the board then failed
    /// because the rig did: a USB host reset it did not carry out, or a
    /// probe that did not come back after one ([`RigFault`]). The
    /// firmware was never given a fair chance to answer, so this is the
    /// rig's fault (design 43 goal 4), not the firmware's.
    ///
    /// [`RigFault`]: crate::recovery::RigFault
    RigFaultAfterWrite {
        /// The board's role.
        role: String,
        /// The images written.
        images: Vec<PathBuf>,
        /// The attach error.
        error: String,
    },
}

/// The outcome of a board whose `images` were written and which was then
/// attached to: [`Outcome::Flashed`] with the build it reported, or, if the
/// attach failed, [`Outcome::RigFaultAfterWrite`] when the rig is to blame
/// ([`is_rig_fault`]) and [`Outcome::NoAnswer`] otherwise.
///
/// [`is_rig_fault`]: crate::recovery::is_rig_fault
pub fn attach_outcome(
    role: String,
    images: Vec<PathBuf>,
    attached: anyhow::Result<String>,
) -> Outcome {
    match attached {
        Ok(build) => Outcome::Flashed {
            role,
            images,
            build,
        },
        Err(e) if crate::recovery::is_rig_fault(&e) => Outcome::RigFaultAfterWrite {
            role,
            images,
            error: format!("{e:#}"),
        },
        Err(e) => Outcome::NoAnswer {
            role,
            images,
            error: format!("{e:#}"),
        },
    }
}

/// The flash step's verdict, which is also `hil flash`'s exit status.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    /// Every board was flashed and answered, or was skipped with a reason.
    Clean,
    /// A flashed board never answered: the run's firmware does not boot.
    FirmwareFailed,
    /// A board could not be flashed at all, the rig failed while attaching
    /// to one it had flashed, or the plan could not be made.
    RigFault,
}

impl Verdict {
    /// The process exit status: the same numbers `hil-report` uses, so the
    /// job's status means one thing whichever step set it (design 43 §4.7).
    pub fn exit_code(self) -> u8 {
        match self {
            Verdict::Clean => 0,
            Verdict::FirmwareFailed => 1,
            Verdict::RigFault => 2,
        }
    }
}

/// The flash step's outcomes, rendered for the job summary.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Summary {
    /// One per inventoried board, in inventory order.
    pub outcomes: Vec<Outcome>,
}

impl Summary {
    /// The worst outcome's verdict: a rig fault outranks a firmware failure,
    /// since a board that could not be flashed says nothing about the code.
    pub fn verdict(&self) -> Verdict {
        let any = |f: fn(&Outcome) -> bool| self.outcomes.iter().any(f);
        if any(|o| {
            matches!(
                o,
                Outcome::FlashFailed { .. } | Outcome::RigFaultAfterWrite { .. }
            )
        }) {
            Verdict::RigFault
        } else if any(|o| matches!(o, Outcome::NoAnswer { .. })) {
            Verdict::FirmwareFailed
        } else {
            Verdict::Clean
        }
    }

    /// The summary as markdown: every board, what was written to it (by
    /// store path) and what it then reported, and every skip with its reason.
    pub fn to_markdown(&self) -> String {
        let mut md = String::from(match self.verdict() {
            Verdict::Clean => "### Flash: every board has the run's firmware, or says why not\n",
            Verdict::FirmwareFailed => {
                "### Flash: the run's firmware did not boot on every board\n"
            }
            Verdict::RigFault => "### Flash: rig fault, a board could not be flashed or reached\n",
        });
        md.push('\n');
        for outcome in &self.outcomes {
            match outcome {
                Outcome::Flashed {
                    role,
                    images,
                    build,
                } => {
                    md.push_str(&format!("- `{role}`: flashed, reports {build}\n"));
                    push_images(&mut md, images);
                }
                Outcome::FlashedNoPort { role, images } => {
                    md.push_str(&format!(
                        "- `{role}`: flashed and booted from main flash; its firmware \
                         serves no management port, so it cannot report a build\n"
                    ));
                    push_images(&mut md, images);
                }
                Outcome::Skipped { role, reason } => {
                    md.push_str(&format!("- `{role}`: not flashed: {reason}\n"));
                }
                Outcome::NoAnswer {
                    role,
                    images,
                    error,
                } => {
                    md.push_str(&format!(
                        "- `{role}`: **flashed, then never answered**: {error}\n"
                    ));
                    push_images(&mut md, images);
                }
                Outcome::RigFaultAfterWrite {
                    role,
                    images,
                    error,
                } => {
                    md.push_str(&format!(
                        "- `{role}`: flashed, then **rig fault while attaching**: {error}\n"
                    ));
                    push_images(&mut md, images);
                }
                Outcome::FlashFailed { role, error } => {
                    md.push_str(&format!(
                        "- `{role}`: **rig fault, not flashed**: {error}\n"
                    ));
                }
            }
        }
        md
    }
}

/// One indented line per image written, by path.
fn push_images(md: &mut String, images: &[PathBuf]) {
    for image in images {
        md.push_str(&format!("  - `{}`\n", image.display()));
    }
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use super::*;

    // The board crates' sources these tests check the plan against, embedded
    // at compile time rather than read at run time: the rig runs this binary
    // from the HIL archive onto a skeleton workspace with no `bins/` in it
    // (`nix/archive.nix`), where a runtime read finds nothing.

    /// Each board crate's manifest, by the directory `node_images` names.
    const BOARD_MANIFESTS: &[(&str, &str)] = &[
        (
            "bins/wayfinder-nrf52840-boot",
            include_str!("../../../bins/wayfinder-nrf52840-boot/Cargo.toml"),
        ),
        (
            "bins/wayfinder-nrf52840",
            include_str!("../../../bins/wayfinder-nrf52840/Cargo.toml"),
        ),
        (
            "bins/wayfinder-nrf52840-dongle",
            include_str!("../../../bins/wayfinder-nrf52840-dongle/Cargo.toml"),
        ),
        (
            "bins/wayfinder-esp32s3",
            include_str!("../../../bins/wayfinder-esp32s3/Cargo.toml"),
        ),
        (
            "bins/wayfinder-esp32c6",
            include_str!("../../../bins/wayfinder-esp32c6/Cargo.toml"),
        ),
        (
            "bins/wayfinder-esp32",
            include_str!("../../../bins/wayfinder-esp32/Cargo.toml"),
        ),
        (
            "bins/wayfinder-wl55jc",
            include_str!("../../../bins/wayfinder-wl55jc/Cargo.toml"),
        ),
    ];

    /// The WL55 relay's entry point, which says whether it serves a
    /// management port.
    const WL55_MAIN: &str = include_str!("../../../bins/wayfinder-wl55jc/src/main.rs");

    const DK: &str = r#"
[[board]]
role  = "alpha"
kind  = "nrf52840-dk"
probe = "P1"
usb   = "U1"
"#;
    const DONGLE: &str = r#"
[[board]]
role = "dongle"
kind = "nrf52840-dongle"
usb  = "U2"
"#;
    const WL55: &str = r#"
[[board]]
role  = "lora"
kind  = "stm32wl55-nucleo"
probe = "S3"
usb   = "S3"
"#;
    const ESP32S3: &str = r#"
[[board]]
role  = "esp32s3"
kind  = "esp32s3"
probe = "C4:9E:7E:12:B8:08"
usb   = "C4:9E:7E:12:B8:08"
"#;

    fn inventory(text: &str) -> Inventory {
        Inventory::parse(text, Path::new("hil.toml")).unwrap()
    }

    /// Write `image` (and, if `record`, its empty build record) into `dir`.
    fn put(dir: &Path, image: &NodeImage, record: bool) -> PathBuf {
        let board = dir.join(Path::new(image.crate_dir).file_name().unwrap());
        std::fs::create_dir_all(&board).unwrap();
        let elf = board.join(image.binary);
        std::fs::write(&elf, b"\x7fELF").unwrap();
        if record {
            std::fs::write(board.join(format!("{}.env", image.binary)), "").unwrap();
        }
        elf
    }

    /// Every image every kind needs, with its record.
    fn full_dir() -> tempfile::TempDir {
        let dir = tempfile::tempdir().unwrap();
        for kind in BoardKind::ALL {
            for image in node_images(kind) {
                put(dir.path(), image, true);
            }
        }
        dir
    }

    fn canonical(dir: &Path, image: &NodeImage) -> PathBuf {
        let board = Path::new(image.crate_dir).file_name().unwrap();
        std::fs::canonicalize(dir.join(board).join(image.binary)).unwrap()
    }

    /// The DK boots through its bootloader, so it takes the bootloader first
    /// and its application second; the others take their one node binary.
    /// Each image names a real board crate, so a renamed crate fails here
    /// rather than on the rig.
    #[test]
    fn each_kind_names_its_node_images_bootloader_first() {
        assert_eq!(
            node_images(BoardKind::Nrf52840Dk),
            [
                NodeImage {
                    crate_dir: "bins/wayfinder-nrf52840-boot",
                    binary: "wayfinder-nrf52840-boot",
                },
                NodeImage {
                    crate_dir: "bins/wayfinder-nrf52840",
                    binary: "wayfinder-nrf52840",
                },
            ]
        );
        assert_eq!(
            node_images(BoardKind::Nrf52840Dongle),
            [NodeImage {
                crate_dir: "bins/wayfinder-nrf52840-dongle",
                binary: "wayfinder-nrf52840-dongle",
            }]
        );
        assert_eq!(
            node_images(BoardKind::Stm32wl55Nucleo),
            [NodeImage {
                crate_dir: "bins/wayfinder-wl55jc",
                binary: "wayfinder-wl55jc",
            }]
        );
        assert_eq!(
            node_images(BoardKind::Esp32s3),
            [NodeImage {
                crate_dir: "bins/wayfinder-esp32s3",
                binary: "wayfinder-esp32s3",
            }]
        );
        assert_eq!(
            node_images(BoardKind::Esp32c6),
            [NodeImage {
                crate_dir: "bins/wayfinder-esp32c6",
                binary: "wayfinder-esp32c6",
            }]
        );
        assert_eq!(
            node_images(BoardKind::Esp32),
            [NodeImage {
                crate_dir: "bins/wayfinder-esp32",
                binary: "wayfinder-esp32",
            }]
        );

        for kind in BoardKind::ALL {
            for image in node_images(kind) {
                let manifest = BOARD_MANIFESTS
                    .iter()
                    .find(|(dir, _)| *dir == image.crate_dir)
                    .map(|(_, manifest)| *manifest)
                    .unwrap_or_else(|| {
                        panic!("add {}'s Cargo.toml to BOARD_MANIFESTS", image.crate_dir)
                    });
                assert!(
                    manifest.contains(&format!("name = \"{}\"", image.binary)),
                    "{} has no binary {}",
                    image.crate_dir,
                    image.binary
                );
            }
        }
    }

    /// Probed boards get their images, by resolved path, in write order.
    #[test]
    fn probed_boards_are_flashed_with_their_images_in_order() {
        let dir = full_dir();
        let steps = plan(
            &inventory(&format!("{DK}{WL55}")),
            Some(dir.path().as_os_str()),
        )
        .unwrap();
        let dk = node_images(BoardKind::Nrf52840Dk);
        let wl = node_images(BoardKind::Stm32wl55Nucleo);
        assert_eq!(
            steps,
            [
                Step::Flash {
                    role: "alpha".into(),
                    kind: BoardKind::Nrf52840Dk,
                    images: vec![canonical(dir.path(), &dk[0]), canonical(dir.path(), &dk[1])],
                    evidence: BootEvidence::ManagementPort,
                },
                Step::Flash {
                    role: "lora".into(),
                    kind: BoardKind::Stm32wl55Nucleo,
                    images: vec![canonical(dir.path(), &wl[0])],
                    evidence: BootEvidence::ProbeOnly,
                },
            ]
        );
    }

    /// A directory of links (how a Nix farm of per-board derivations looks)
    /// reports the store path each link points at, which is what step 6
    /// asks the summary to list.
    #[test]
    fn an_image_behind_a_symlink_is_reported_by_its_target() {
        let store = tempfile::tempdir().unwrap();
        let image = node_images(BoardKind::Stm32wl55Nucleo)[0];
        let real = put(store.path(), &image, true);

        let farm = tempfile::tempdir().unwrap();
        let board = farm.path().join("wayfinder-wl55jc");
        std::fs::create_dir(&board).unwrap();
        std::os::unix::fs::symlink(&real, board.join(image.binary)).unwrap();
        std::fs::write(board.join(format!("{}.env", image.binary)), "").unwrap();

        let steps = plan(&inventory(WL55), Some(farm.path().as_os_str())).unwrap();
        let [Step::Flash { images, .. }] = steps.as_slice() else {
            panic!("{steps:?}");
        };
        assert_eq!(images, &[std::fs::canonicalize(&real).unwrap()]);
    }

    /// The dongle has no probe, and the rig has no DFU path to it yet, so it
    /// is skipped with a reason that says so, even when its image is there.
    /// The skip is visible; the build-identity test still judges the board.
    #[test]
    fn a_board_without_a_probe_is_skipped_with_a_reason() {
        let dir = full_dir();
        let steps = plan(&inventory(DONGLE), Some(dir.path().as_os_str())).unwrap();
        let [
            Step::Skip {
                role,
                kind: BoardKind::Nrf52840Dongle,
                reason,
            },
        ] = steps.as_slice()
        else {
            panic!("{steps:?}");
        };
        assert_eq!(role, "dongle");
        assert!(reason.contains("probe"), "{reason}");
        assert!(reason.contains("DFU"), "{reason}");
        assert!(reason.contains("#309"), "{reason}");
    }

    /// The ESP32-S3 has a probe, but no write path the rig has shown keeps
    /// its `partitions.csv` (and the identity partition it names), so it is
    /// skipped with a reason naming wf-360, even when its image is there. It
    /// is never written with `probe-rs download`'s default layout instead.
    #[test]
    fn an_esp32s3_is_skipped_until_the_rig_has_a_write_path_for_it() {
        let dir = full_dir();
        let steps = plan(&inventory(ESP32S3), Some(dir.path().as_os_str())).unwrap();
        let [
            Step::Skip {
                role,
                kind: BoardKind::Esp32s3,
                reason,
            },
        ] = steps.as_slice()
        else {
            panic!("{steps:?}");
        };
        assert_eq!(role, "esp32s3");
        assert!(reason.contains("partitions.csv"), "{reason}");
        assert!(reason.contains("wf-360"), "{reason}");
    }

    /// The C6 and the original ESP32 are skipped for the S3's reason: no write
    /// path the rig has shown keeps the `partitions.csv` their identity lives
    /// in. The ESP32 has no probe at all, so only `espflash` over its bridge
    /// could write it.
    #[test]
    fn every_esp_is_skipped_until_the_rig_has_a_write_path_for_it() {
        for kind in [BoardKind::Esp32s3, BoardKind::Esp32c6, BoardKind::Esp32] {
            let reason = unwritable(kind).unwrap_or_else(|| panic!("{kind:?} is writable"));
            assert!(reason.contains(kind.name()), "{reason}");
            assert!(reason.contains("partitions.csv"), "{reason}");
            assert!(reason.contains("wf-360"), "{reason}");
        }
    }

    /// Exactly the kinds `plan` would write are the ones it can write: the DK
    /// and the WL55 today.
    #[test]
    fn only_the_dk_and_the_wl55_have_a_write_path() {
        for kind in BoardKind::ALL {
            let writable = matches!(kind, BoardKind::Nrf52840Dk | BoardKind::Stm32wl55Nucleo);
            assert_eq!(unwritable(kind).is_none(), writable, "{kind:?}");
        }
    }

    /// A board the rig can flash, with no image for it, fails the plan with
    /// the path it looked for. Skipping would leave the board on stale
    /// firmware, and building is what the directory exists to prevent.
    #[test]
    fn a_missing_image_for_a_probed_board_is_an_error() {
        let dir = tempfile::tempdir().unwrap();
        // The bootloader is there; the application is not.
        put(dir.path(), &node_images(BoardKind::Nrf52840Dk)[0], true);
        let err = plan(&inventory(DK), Some(dir.path().as_os_str()))
            .unwrap_err()
            .to_string();
        let wanted = dir
            .path()
            .join("wayfinder-nrf52840")
            .join("wayfinder-nrf52840");
        assert!(err.contains(&wanted.display().to_string()), "{err}");
        assert!(err.contains("alpha"), "{err}");
        assert!(!err.contains("cargo"), "{err}");
    }

    /// An image with no build record is refused here as it is for a test's
    /// example image: one layout, one rule.
    #[test]
    fn an_image_without_its_build_record_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        put(
            dir.path(),
            &node_images(BoardKind::Stm32wl55Nucleo)[0],
            false,
        );
        let err = plan(&inventory(WL55), Some(dir.path().as_os_str()))
            .unwrap_err()
            .to_string();
        assert!(err.contains("wayfinder-wl55jc.env"), "{err}");
    }

    /// A firmware set holding every probed kind's images passes, and lists
    /// each one. The dongle's image is not required: the rig cannot flash it.
    #[test]
    fn a_complete_firmware_set_passes_the_check() {
        let dir = tempfile::tempdir().unwrap();
        for kind in [BoardKind::Nrf52840Dk, BoardKind::Stm32wl55Nucleo] {
            for image in node_images(kind) {
                put(dir.path(), image, true);
            }
        }
        let images = check_images(Some(dir.path().as_os_str())).unwrap();
        let mut want: Vec<PathBuf> = [BoardKind::Nrf52840Dk, BoardKind::Stm32wl55Nucleo]
            .iter()
            .flat_map(|&kind| node_images(kind))
            .map(|image| canonical(dir.path(), image))
            .collect();
        want.sort();
        let mut got = images;
        got.sort();
        assert_eq!(got, want);
    }

    /// A firmware set with the DK's images but not the WL55's fails the
    /// check, though `plan` would pass it for an inventory of the DK alone:
    /// the gap must show before an inventory adds the board, not after.
    #[test]
    fn a_firmware_set_missing_a_probed_kind_fails_the_check() {
        let dir = tempfile::tempdir().unwrap();
        for image in node_images(BoardKind::Nrf52840Dk) {
            put(dir.path(), image, true);
        }
        assert!(plan(&inventory(DK), Some(dir.path().as_os_str())).is_ok());

        let err = check_images(Some(dir.path().as_os_str()))
            .unwrap_err()
            .to_string();
        assert!(err.contains("stm32wl55-nucleo"), "{err}");
        assert!(err.contains("wayfinder-wl55jc"), "{err}");
    }

    /// Every missing image is named, so one run of the check lists the
    /// whole gap rather than the first hole in it.
    #[test]
    fn the_check_names_every_missing_image() {
        let dir = tempfile::tempdir().unwrap();
        let err = format!(
            "{:#}",
            check_images(Some(dir.path().as_os_str())).unwrap_err()
        );
        for kind in [BoardKind::Nrf52840Dk, BoardKind::Stm32wl55Nucleo] {
            for image in node_images(kind) {
                assert!(err.contains(image.binary), "{}: {err}", image.binary);
            }
        }
        assert!(!err.contains("nrf52840-dongle"), "{err}");
        assert!(!err.contains("esp32s3"), "{err}");
    }

    /// The check refuses an unset or empty directory as `plan` does.
    #[test]
    fn the_check_refuses_an_unset_or_empty_firmware_dir() {
        for dir in [None, Some(OsStr::new(""))] {
            let err = check_images(dir).unwrap_err().to_string();
            assert!(err.contains(FIRMWARE_DIR_ENV), "{dir:?}: {err}");
        }
    }

    /// No directory means the job asked to flash and gave nothing to flash
    /// with; set but empty is the same mistake, not "build it".
    #[test]
    fn an_unset_or_empty_firmware_dir_is_an_error() {
        for dir in [None, Some(OsStr::new(""))] {
            let err = plan(&inventory(WL55), dir).unwrap_err().to_string();
            assert!(err.contains(FIRMWARE_DIR_ENV), "{dir:?}: {err}");
        }
    }

    /// An inventory with no boards has nothing to flash, and that is not an
    /// error: the run's health step already failed on it.
    #[test]
    fn an_empty_inventory_plans_nothing() {
        let dir = tempfile::tempdir().unwrap();
        assert_eq!(
            plan(&Inventory::empty(), Some(dir.path().as_os_str())).unwrap(),
            []
        );
    }

    fn flashed(role: &str) -> Outcome {
        Outcome::Flashed {
            role: role.into(),
            images: vec![PathBuf::from(format!(
                "/nix/store/aaaa-firmware-{role}/{role}.elf"
            ))],
            build: "0.1.0-16e1b84".into(),
        }
    }

    fn skipped() -> Outcome {
        Outcome::Skipped {
            role: "dongle".into(),
            reason: "no probe, and no DFU path on the rig yet (#309)".into(),
        }
    }

    fn no_answer() -> Outcome {
        Outcome::NoAnswer {
            role: "lora".into(),
            images: vec![PathBuf::from("/nix/store/bbbb-firmware-lora/lora.elf")],
            error: "did not answer its management port within 10s".into(),
        }
    }

    fn flash_failed() -> Outcome {
        Outcome::FlashFailed {
            role: "alpha".into(),
            error: "probe-rs download exited 1: no probe found".into(),
        }
    }

    /// The exit statuses are `hil-report`'s: 0 clean, 1 the code's fault,
    /// 2 the rig's.
    #[test]
    fn verdicts_exit_with_hil_reports_codes() {
        assert_eq!(Verdict::Clean.exit_code(), 0);
        assert_eq!(Verdict::FirmwareFailed.exit_code(), 1);
        assert_eq!(Verdict::RigFault.exit_code(), 2);
    }

    /// A skip is reported, not failed: it is the build-identity test's job
    /// to judge what the board runs.
    #[test]
    fn flashed_and_skipped_boards_are_clean() {
        let summary = Summary {
            outcomes: vec![flashed("alpha"), skipped()],
        };
        assert_eq!(summary.verdict(), Verdict::Clean);
        assert_eq!(Summary { outcomes: vec![] }.verdict(), Verdict::Clean);
    }

    /// A board that took its images and then never answered ran the code
    /// under test and failed: a firmware failure, not a rig fault.
    #[test]
    fn a_flashed_board_that_never_answers_is_a_firmware_failure() {
        let summary = Summary {
            outcomes: vec![flashed("alpha"), no_answer()],
        };
        assert_eq!(summary.verdict(), Verdict::FirmwareFailed);
    }

    /// A probe that cannot write says nothing about the code, and outranks
    /// any firmware failure beside it (design 43 goal 4).
    #[test]
    fn a_failed_flash_is_a_rig_fault_whatever_else_happened() {
        let summary = Summary {
            outcomes: vec![no_answer(), flash_failed(), flashed("beta")],
        };
        assert_eq!(summary.verdict(), Verdict::RigFault);
    }

    /// The summary names every board, the store path of each image written
    /// and the build it then reported, every skip's reason, and every
    /// failure's error (design 43 §4.7 step 6).
    #[test]
    fn the_summary_lists_store_paths_reasons_and_errors() {
        let md = Summary {
            outcomes: vec![flashed("alpha"), skipped(), no_answer(), flash_failed()],
        }
        .to_markdown();
        for wanted in [
            "alpha",
            "/nix/store/aaaa-firmware-alpha/alpha.elf",
            "0.1.0-16e1b84",
            "dongle",
            "no DFU path on the rig yet (#309)",
            "lora",
            "/nix/store/bbbb-firmware-lora/lora.elf",
            "did not answer its management port",
            "no probe found",
        ] {
            assert!(md.contains(wanted), "missing {wanted:?} in:\n{md}");
        }
    }

    /// Each verdict has its own heading, so a reader of the job summary can
    /// tell "the rig could not flash" from "the firmware did not boot".
    #[test]
    fn the_summary_heading_names_the_verdict() {
        let heading = |outcomes: Vec<Outcome>| {
            Summary { outcomes }
                .to_markdown()
                .lines()
                .next()
                .unwrap()
                .to_owned()
        };
        let clean = heading(vec![flashed("alpha")]);
        let firmware = heading(vec![no_answer()]);
        let rig = heading(vec![flash_failed()]);
        assert!(clean.starts_with('#'), "{clean}");
        assert!(rig.contains("rig"), "{rig}");
        assert!(firmware.contains("firmware"), "{firmware}");
        assert_ne!(clean, firmware);
        assert_ne!(firmware, rig);
    }

    /// A kind whose node image serves no management port proves it booted
    /// by the probe alone. Pinned against the image's source, so a WL55 that
    /// gains a port (#75) fails here and is moved to attaching.
    #[test]
    fn a_node_image_without_a_management_port_is_checked_by_probe_only() {
        assert_eq!(
            boot_evidence(BoardKind::Nrf52840Dk),
            BootEvidence::ManagementPort
        );
        assert_eq!(
            boot_evidence(BoardKind::Nrf52840Dongle),
            BootEvidence::ManagementPort
        );
        assert_eq!(
            boot_evidence(BoardKind::Stm32wl55Nucleo),
            BootEvidence::ProbeOnly
        );
        assert_eq!(
            boot_evidence(BoardKind::Esp32s3),
            BootEvidence::ManagementPort
        );
        assert_eq!(
            boot_evidence(BoardKind::Esp32c6),
            BootEvidence::ManagementPort
        );
        assert_eq!(
            boot_evidence(BoardKind::Esp32),
            BootEvidence::ManagementPort
        );

        assert!(
            !WL55_MAIN.contains("run_with_mgmt"),
            "wayfinder-wl55jc now serves a management port; attach to it"
        );
    }

    /// A WL55 whose image was written and which reset cleanly is a clean
    /// run: it is not attached to, and it is not a firmware failure.
    #[test]
    fn a_written_wl55_is_clean_and_says_it_cannot_report_a_build() {
        let dir = full_dir();
        let steps = plan(&inventory(WL55), Some(dir.path().as_os_str())).unwrap();
        let [
            Step::Flash {
                role,
                images,
                evidence,
                ..
            },
        ] = steps.as_slice()
        else {
            panic!("{steps:?}");
        };
        let AfterWrite::Done(outcome) = after_write(role.clone(), images.clone(), *evidence) else {
            panic!("a WL55 must not be attached to");
        };
        let summary = Summary {
            outcomes: vec![outcome],
        };
        assert_eq!(summary.verdict(), Verdict::Clean);
        assert_eq!(summary.verdict().exit_code(), 0);
        let md = summary.to_markdown();
        assert!(md.contains("cannot report a build"), "{md}");
        assert!(md.contains("wayfinder-wl55jc"), "{md}");
    }

    /// A board whose firmware serves the management port is still attached
    /// to, so one that never answers is still caught.
    #[test]
    fn a_board_with_a_management_port_is_attached_to() {
        let images = vec![PathBuf::from("/s/app")];
        assert_eq!(
            after_write("alpha".into(), images.clone(), BootEvidence::ManagementPort),
            AfterWrite::Attach {
                role: "alpha".into(),
                images,
            }
        );
    }

    fn host_reset_failed() -> Outcome {
        Outcome::RigFaultAfterWrite {
            role: "alpha".into(),
            images: vec![PathBuf::from("/nix/store/cccc-firmware-alpha/alpha.elf")],
            error: "the rig did not carry out the USB host reset".into(),
        }
    }

    /// An attach that failed because the rig did is the rig's fault, and
    /// one that failed for any other reason is the firmware's.
    #[test]
    fn an_attach_the_rig_failed_is_told_from_one_the_firmware_failed() {
        let images = vec![PathBuf::from("/s/app")];
        let fault = anyhow::anyhow!("never claimed").context(crate::recovery::RigFault(
            "board \"alpha\" vanished from the USB bus, and the rig could not reset its host"
                .into(),
        ));
        assert!(matches!(
            attach_outcome("alpha".into(), images.clone(), Err(fault)),
            Outcome::RigFaultAfterWrite { ref role, ref error, .. }
                if role == "alpha" && error.contains("could not reset its host")
        ));

        let silent = anyhow::anyhow!("did not answer its management port within 10s");
        assert!(matches!(
            attach_outcome("alpha".into(), images.clone(), Err(silent)),
            Outcome::NoAnswer { .. }
        ));

        assert_eq!(
            attach_outcome("alpha".into(), images.clone(), Ok("`0.1.0`".into())),
            Outcome::Flashed {
                role: "alpha".into(),
                images,
                build: "`0.1.0`".into(),
            }
        );
    }

    /// A rig fault after the write exits 2 like a failed write, and
    /// outranks a firmware failure beside it.
    #[test]
    fn a_rig_fault_after_the_write_is_a_rig_fault() {
        let summary = Summary {
            outcomes: vec![no_answer(), host_reset_failed(), flashed("beta")],
        };
        assert_eq!(summary.verdict(), Verdict::RigFault);
        assert_eq!(summary.verdict().exit_code(), 2);
    }

    /// Its summary line says the rig failed, names what was written, and
    /// carries the error.
    #[test]
    fn the_summary_says_a_rig_fault_after_the_write_and_lists_its_images() {
        let md = Summary {
            outcomes: vec![host_reset_failed()],
        }
        .to_markdown();
        assert!(md.lines().next().unwrap().contains("rig"), "{md}");
        for wanted in [
            "`alpha`",
            "rig fault",
            "/nix/store/cccc-firmware-alpha/alpha.elf",
            "did not carry out the USB host reset",
        ] {
            assert!(md.contains(wanted), "missing {wanted:?} in:\n{md}");
        }
    }
}
