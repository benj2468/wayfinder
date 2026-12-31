//! One physical board: flashing it, resetting it, and finding its management
//! port.
//!
//! Everything here shells out to `probe-rs`, which is already in the devShell
//! and is what a human at the bench would run — so a harness failure stays
//! reproducible by hand.
//!
//! **Flashing a node is not here.** `just flash-<board>` already does it, and
//! does more: the board's configured runner is `probe-rs run …`,
//! which flashes *and* attaches RTT so the boot output is visible.
//! [`Board::flash`] exists for the other case — a test whose subject needs
//! firmware no operator would flash by hand, like the WL55's REYAX echo image
//! (`tests/reyax_interop.rs`). Such a test leaves that image on the board, and
//! says so.

use std::io::Write;
use std::path::Path;
use std::path::PathBuf;
use std::process::Command;

use crate::inventory::BoardSpec;
use crate::node::Node;
use crate::probe;
use crate::usb;

/// One attached board, addressed the way the inventory describes it.
#[derive(Debug, Clone)]
pub struct Board {
    spec: BoardSpec,
}

impl Board {
    /// Wrap an inventory entry.
    pub fn new(spec: BoardSpec) -> Board {
        Board { spec }
    }

    /// How the inventory describes this board.
    pub fn spec(&self) -> &BoardSpec {
        &self.spec
    }

    /// The role this board plays.
    pub fn role(&self) -> &str {
        &self.spec.role
    }

    /// The device node of this board's CDC-ACM management port.
    ///
    /// Resolved through the USB serial every time rather than cached: a board
    /// that resets re-enumerates, and may come back on a different node.
    pub fn management_port(&self) -> anyhow::Result<PathBuf> {
        let devices = usb::enumerate()?;
        Ok(usb::match_device(&devices, &self.spec.usb)?.to_path_buf())
    }

    /// The debug probe's serial, for a board that has one.
    ///
    /// The inventory names a *serial*; `probe-rs --probe` takes a
    /// `VID:PID:Serial` selector and rejects a bare one, so this resolves the
    /// former to the latter against what is currently attached.
    ///
    /// Guaranteed present for a probed board: the inventory rejects a
    /// [`BoardKind::has_probe`] entry without one at load time
    /// ([`InventoryError::ProbeRequired`](crate::InventoryError::ProbeRequired)),
    /// so a missing probe here is unreachable rather than merely unlikely.
    pub(crate) fn probe(&self) -> anyhow::Result<String> {
        let wanted = self.spec.probe.as_deref().ok_or_else(|| {
            anyhow::anyhow!(
                "board {:?} ({:?}) has no probe serial",
                self.spec.role,
                self.spec.kind
            )
        })?;
        Ok(probe::resolve(&probe::list()?, wanted)?.to_string())
    }

    /// Reset this board.
    ///
    /// **A reset is not a power cycle** (design 21 §6.2): RAM contents and some
    /// peripheral state do not necessarily behave as they would across a real
    /// power cut, which matters for exactly the persistence tests that most
    /// want one. A test that depends on the difference must say so.
    pub fn reset(&self) -> anyhow::Result<()> {
        if !self.spec.kind.has_probe() {
            // Not a `todo!()`: there is no reset path to build. A dongle is
            // reset by unplugging it, so a test needing one asks for a probed
            // board and skips otherwise.
            anyhow::bail!(
                "board {:?} is a {:?}, which has no probe and so cannot be reset from the host \
                 -- ask for a probed board, or power-cycle it by hand",
                self.spec.role,
                self.spec.kind
            );
        }
        run(Command::new("probe-rs")
            .arg("reset")
            .args(["--chip", self.spec.kind.chip()])
            .args(["--probe", &self.probe()?]))
        .map(drop)
    }

    /// Cut this board's power and restore it, then attach once it answers.
    ///
    /// Runs `uhubctl -a cycle` on the hub port the inventory's `power` table
    /// names (design 43 §4.5), then waits for the management port the way
    /// [`Node::attach`] defines readiness: a successful `GetNodeInfo`, not a
    /// device node reappearing. The live connection is returned because a test
    /// that cut power wants to ask the board what survived.
    ///
    /// **A board without a `power` table is an error here, never a reset.**
    /// Ask for the board through [`Rig::powered`](crate::Rig::powered), which
    /// skips such a board with a reason, rather than calling this on any board
    /// and finding out at run time.
    ///
    /// A uhubctl failure is a rig fault, and its message says so: the board
    /// was never power-cycled, so nothing about the code under test was
    /// learned.
    pub async fn power_cycle(&self) -> anyhow::Result<Node> {
        self.cycle_power()?;
        Node::wait_for(self).await
    }

    /// Cut this board's power and restore it, without waiting for it to
    /// answer: the `uhubctl` half of [`power_cycle`](Self::power_cycle).
    /// Split out so a recovery can tell a rig fault (this failed, nothing was
    /// cut) from a board that was cut and stayed silent.
    pub(crate) fn cycle_power(&self) -> anyhow::Result<()> {
        let mut command = self.power_cycle_command()?;
        run(&mut command).map(drop).map_err(|e| {
            e.context(format!(
                "rig fault: could not power-cycle board {:?} (is its hub's port switchable? \
                 `uhubctl` lists it with `ppps` if so)",
                self.spec.role
            ))
        })
    }

    /// The `uhubctl` invocation that cycles this board's port, or why there is
    /// none. Split out so the command line is testable without a hub.
    fn power_cycle_command(&self) -> anyhow::Result<Command> {
        let Some(power) = &self.spec.power else {
            anyhow::bail!(
                "board {:?} has no `power` table, so the harness cannot cut its power \
                 (a reset is a different experiment; ask for it with `Rig::powered`)",
                self.spec.role
            );
        };
        let mut command = Command::new("uhubctl");
        command
            .args(["-l", &power.hub])
            .args(["-p", &power.port.to_string()])
            .args(["-a", "cycle"]);
        Ok(command)
    }

    /// Flash `elf` onto this board, reset it, and confirm it booted the image.
    ///
    /// `probe-rs download` leaves the core halted in its flash loader in RAM,
    /// so the reset is what starts the image. The check after it catches the
    /// one way a correct flash still never runs: a part that boots its ROM
    /// bootloader instead (see [`BoardKind::boot_remap_register`]), which
    /// presents as firmware that does nothing at all.
    ///
    /// [`BoardKind::boot_remap_register`]: crate::BoardKind::boot_remap_register
    pub fn flash(&self, elf: &Path) -> anyhow::Result<()> {
        self.flash_all(&[elf.to_path_buf()])
    }

    /// After a reset, confirm a part that can boot its ROM bootloader by
    /// accident did not (see [`BoardKind::boot_remap_register`]).
    ///
    /// [`BoardKind::boot_remap_register`]: crate::BoardKind::boot_remap_register
    fn check_booted_main_flash(&self) -> anyhow::Result<()> {
        let Some(register) = self.spec.kind.boot_remap_register() else {
            return Ok(());
        };
        let stdout = run(Command::new("probe-rs")
            .arg("read")
            .args(["--chip", self.spec.kind.chip()])
            .args(["--probe", &self.probe()?])
            .arg("b32")
            .arg(format!("{register:#010x}"))
            .arg("1"))?;
        let value = parse_read_word(&stdout).ok_or_else(|| {
            anyhow::anyhow!("could not read the boot remap register from {stdout:?}")
        })?;
        if !booted_from_main_flash(value) {
            anyhow::bail!(
                "board {:?} booted its ROM bootloader, not the image just flashed \
                 (boot remap register {register:#010x} = {value:#010x}). This part decides what to \
                 boot at power-on and a reset does not revisit it: unplug and replug the board once",
                self.spec.role
            );
        }
        Ok(())
    }

    /// Flash every image in `elves`, in order, then reset this board once and
    /// confirm it booted, as [`flash`](Self::flash) does for one image.
    ///
    /// For a board whose firmware is more than one image: an nRF52840 DK
    /// boots its application through a bootloader (design 31 §3.1), so the
    /// two are written back to back and the board is reset only once both
    /// are in place. Each image lands in its own flash region, so writing one
    /// does not disturb the other.
    ///
    /// The bootloader's state page is blanked first
    /// ([`BoardKind::blank_boot_state`]). It can hold an update that was not
    /// confirmed, and the bootloader would then answer the reset here by
    /// putting the old image back over the one just written (wf-xa8y).
    ///
    /// [`BoardKind::blank_boot_state`]: crate::BoardKind::blank_boot_state
    pub fn flash_all(&self, elves: &[PathBuf]) -> anyhow::Result<()> {
        let probe = self.probe_of_flashable(elves)?;
        if let Some(blank) = self.spec.kind.blank_boot_state() {
            let mut file = tempfile::Builder::new().suffix(".hex").tempfile()?;
            file.write_all(blank.as_bytes())?;
            if let Some(mut command) = self.blank_boot_state_command(&probe, file.path()) {
                run(&mut command)?;
            }
        }
        for mut command in self.download_commands(&probe, elves)? {
            run(&mut command)?;
        }
        self.reset()?;
        self.check_booted_main_flash()
    }

    /// This board's resolved probe selector, once [`download_commands`]'s
    /// checks pass, so a board that cannot be flashed fails before any probe
    /// is enumerated.
    ///
    /// [`download_commands`]: Self::download_commands
    fn probe_of_flashable(&self, elves: &[PathBuf]) -> anyhow::Result<String> {
        self.download_commands("", elves)?;
        self.probe()
    }

    /// The `probe-rs download` invocation that writes `hex`, this board's
    /// [`BoardKind::blank_boot_state`], or `None` for a board with no such
    /// state. Split out for the same reason as [`download_commands`].
    ///
    /// [`BoardKind::blank_boot_state`]: crate::BoardKind::blank_boot_state
    /// [`download_commands`]: Self::download_commands
    fn blank_boot_state_command(&self, probe: &str, hex: &Path) -> Option<Command> {
        self.spec.kind.blank_boot_state()?;
        let mut command = Command::new("probe-rs");
        command
            .arg("download")
            .args(["--chip", self.spec.kind.chip()])
            .args(["--probe", probe])
            .arg("--non-interactive")
            .args(["--binary-format", "hex"])
            .arg(hex);
        Some(command)
    }

    /// The `probe-rs download` invocations that write `elves` through the
    /// probe `probe` names, in order, or why there are none. Split out, with
    /// the probe already resolved, so the command lines are testable without
    /// enumerating a probe.
    fn download_commands(&self, probe: &str, elves: &[PathBuf]) -> anyhow::Result<Vec<Command>> {
        if !self.spec.kind.has_probe() {
            anyhow::bail!(
                "board {:?} is a {:?}, which has no probe and so cannot be flashed from the host",
                self.spec.role,
                self.spec.kind
            );
        }
        if let Some(reason) = crate::flash::unwritable(self.spec.kind) {
            anyhow::bail!("board {:?} cannot be flashed: {reason}", self.spec.role);
        }
        anyhow::ensure!(
            !elves.is_empty(),
            "no images to flash onto board {:?}",
            self.spec.role
        );
        let chip = self.spec.kind.chip();
        Ok(elves
            .iter()
            .map(|elf| {
                let mut command = Command::new("probe-rs");
                command
                    .arg("download")
                    .args(["--chip", chip])
                    .args(["--probe", probe])
                    .arg("--non-interactive")
                    .arg(elf);
                command
            })
            .collect())
    }
}

/// The word in a `probe-rs read b32 <addr> 1` line, `"40010000: 00000001"`.
fn parse_read_word(stdout: &str) -> Option<u32> {
    let line = stdout.lines().find(|l| l.contains(':'))?;
    let word = line.split(':').nth(1)?.trim();
    u32::from_str_radix(word, 16).ok()
}

/// Whether an STM32 `SYSCFG_MEMRMP` value says main flash is mapped at `0`.
/// `MEM_MODE` is the low three bits; `000` is main flash, and every other
/// value — system flash (`001`) above all — means the image is not running.
fn booted_from_main_flash(memrmp: u32) -> bool {
    memrmp & 0b111 == 0
}

/// Run a command, turning a non-zero exit into an error carrying its stderr.
///
/// The stderr matters more than the status: `probe-rs` reports a permissions
/// problem, a probe that is not attached, and a chip that did not respond with
/// three quite different messages and one exit code.
///
/// Returns stdout, for the one caller that reads a value back.
fn run(command: &mut Command) -> anyhow::Result<String> {
    let rendered = format!("{command:?}");
    let output = command
        .output()
        .map_err(|e| anyhow::anyhow!("running {rendered}: {e}"))?;
    let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
    if output.status.success() {
        return Ok(stdout);
    }
    // Some tools (uhubctl among them) explain a failure on stdout; fall back
    // to it so the error is never just an exit code.
    let stderr = String::from_utf8_lossy(&output.stderr);
    let said = if stderr.trim().is_empty() {
        stdout.trim()
    } else {
        stderr.trim()
    };
    Err(anyhow::anyhow!(
        "{rendered} exited {}: {said}",
        output.status
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::inventory::BoardKind;
    use crate::inventory::PowerSpec;

    /// The shape `probe-rs read` prints, including the warning it emits on a
    /// dual-core part — which goes to stderr, but is tolerated here anyway.
    #[test]
    fn reads_the_word_from_probe_rs_output() {
        assert_eq!(parse_read_word("40010000: 00000001\n"), Some(1));
        assert_eq!(parse_read_word("e000ed08: 1fff0000\n"), Some(0x1FFF_0000));
        assert_eq!(parse_read_word(""), None);
        assert_eq!(parse_read_word("40010000: zz\n"), None);
    }

    /// The two values seen on the bench: main flash after a power cycle, the
    /// ROM bootloader before one.
    #[test]
    fn only_main_flash_counts_as_booted() {
        assert!(booted_from_main_flash(0b000));
        assert!(
            !booted_from_main_flash(0b001),
            "system flash: the ROM bootloader"
        );
        assert!(!booted_from_main_flash(0b011), "SRAM");
        assert!(
            booted_from_main_flash(0xFFFF_FF00),
            "only MEM_MODE's three bits count"
        );
    }

    fn spec(power: Option<PowerSpec>) -> BoardSpec {
        BoardSpec {
            role: "alpha".to_string(),
            kind: BoardKind::Nrf52840Dk,
            probe: Some("001050288335".to_string()),
            usb: "F4CE3684A1B2".to_string(),
            power,
        }
    }

    /// A power cycle is uhubctl cutting and restoring the board's own hub
    /// port, addressed by the location and port the inventory names.
    #[test]
    fn a_power_cycle_is_uhubctl_on_the_boards_port() {
        let board = Board::new(spec(Some(PowerSpec {
            hub: "1-1.4".to_string(),
            port: 2,
        })));
        let command = board.power_cycle_command().unwrap();
        assert_eq!(command.get_program(), "uhubctl");
        let args: Vec<_> = command.get_args().collect();
        assert_eq!(args, ["-l", "1-1.4", "-p", "2", "-a", "cycle"]);
    }

    /// A board with no `power` entry cannot be power-cycled, and is not reset
    /// instead (design 43 §4.5): the error names `power` and runs nothing.
    #[test]
    fn a_board_without_power_is_not_reset_instead() {
        let board = Board::new(spec(None));
        let err = board.power_cycle_command().unwrap_err().to_string();
        assert!(err.contains("`power`"), "{err}");
    }

    /// Several images are several downloads, in the order given, each to
    /// this board's own probe and chip.
    #[test]
    fn several_images_are_downloaded_in_order() {
        let board = Board::new(spec(None));
        let elves = [PathBuf::from("/s/boot"), PathBuf::from("/s/app")];
        let commands = board
            .download_commands("1366:1051:001050288335", &elves)
            .unwrap();
        let lines: Vec<Vec<_>> = commands
            .iter()
            .map(|c| {
                assert_eq!(c.get_program(), "probe-rs");
                c.get_args().collect()
            })
            .collect();
        assert_eq!(
            lines,
            [
                [
                    "download",
                    "--chip",
                    "nRF52840_xxAA",
                    "--probe",
                    "1366:1051:001050288335",
                    "--non-interactive",
                    "/s/boot"
                ],
                [
                    "download",
                    "--chip",
                    "nRF52840_xxAA",
                    "--probe",
                    "1366:1051:001050288335",
                    "--non-interactive",
                    "/s/app"
                ],
            ]
        );
    }

    /// A DK's bootloader keeps its swap state in flash. Left at "swapped, not
    /// confirmed", it would undo the flash at the reset that follows, so the
    /// page is written blank first (wf-xa8y). No other board has one.
    #[test]
    fn a_dk_gets_a_blank_bootloader_state() {
        let hex = Path::new("/s/blank.hex");
        let command = Board::new(spec(None))
            .blank_boot_state_command("1366:1051:001050288335", hex)
            .unwrap();
        assert_eq!(command.get_program(), "probe-rs");
        let args: Vec<_> = command.get_args().collect();
        assert_eq!(
            args,
            [
                "download",
                "--chip",
                "nRF52840_xxAA",
                "--probe",
                "1366:1051:001050288335",
                "--non-interactive",
                "--binary-format",
                "hex",
                "/s/blank.hex"
            ]
        );

        let mut wl55 = spec(None);
        wl55.kind = BoardKind::Stm32wl55Nucleo;
        assert!(
            Board::new(wl55)
                .blank_boot_state_command("p", hex)
                .is_none()
        );
    }

    /// Nothing to write is a mistake in the caller, not a bare reset; and a
    /// board with no probe cannot be written at all.
    #[test]
    fn no_images_or_no_probe_downloads_nothing() {
        let board = Board::new(spec(None));
        assert!(board.download_commands("p", &[]).is_err());

        let mut dongle = spec(None);
        dongle.kind = BoardKind::Nrf52840Dongle;
        dongle.probe = None;
        let err = Board::new(dongle)
            .download_commands("p", &[PathBuf::from("/s/app")])
            .unwrap_err()
            .to_string();
        assert!(err.contains("no probe"), "{err}");
    }

    /// An ESP32-S3 has a probe, but `probe-rs download` has not been shown to
    /// keep its `partitions.csv`, so nothing here writes one until the rig
    /// has a write path for it (wf-360). Its probe still resets it.
    #[test]
    fn an_esp32s3_is_not_downloaded_to() {
        let mut s3 = spec(None);
        s3.kind = BoardKind::Esp32s3;
        s3.probe = Some("C4:9E:7E:12:B8:08".to_string());
        let err = Board::new(s3)
            .download_commands("303a:1001:C4:9E:7E:12:B8:08", &[PathBuf::from("/s/app")])
            .unwrap_err()
            .to_string();
        assert!(err.contains("wf-360"), "{err}");
    }
}
