//! Building test-only firmware from inside a test.
//!
//! For the rare test whose subject needs an image no operator flashes by hand
//! (`tests/reyax_interop.rs`'s echo firmware), and whose build depends on the
//! inventory — the radio's frequency is a build-time input, because which band
//! is licence-free depends on where the rig is. A recipe could not know that
//! value without parsing the inventory itself.
//!
//! The board crates are each their own Cargo workspace with their own target,
//! so this shells out to `cargo` in that directory, exactly as a human would.
//! It needs the devShell's embedded toolchain, which `just hil` runs inside.
//!
//! **On the rack it never builds** (design 43 §4.4, goal 3): the workflow sets
//! [`FIRMWARE_DIR_ENV`] to a directory of images built off the rig, and the
//! harness takes the image from there or fails. It never falls back to
//! `cargo`, since a Pi 3 compiling firmware mid-run is the thing that
//! directory exists to prevent. The layout is
//!
//! ```text
//! $WAYFINDER_HIL_FIRMWARE/<board crate>/<example>      the ELF
//! $WAYFINDER_HIL_FIRMWARE/<board crate>/<example>.env  its build inputs
//! ```
//!
//! where `<board crate>` is the last component of the crate directory
//! (`wayfinder-wl55jc`). The `.env` file records the environment the image was
//! built with, one `KEY=VALUE` per line, and must equal what the test asks
//! for: an echo image built for another frequency would otherwise flash, never
//! answer, and fail as a radio fault.

use std::ffi::OsStr;
use std::path::Path;
use std::path::PathBuf;
use std::process::Command;
use std::process::Stdio;

/// The environment variable naming a directory of prebuilt firmware images.
///
/// Set, even to an empty string, it means "never build": see the module docs
/// for the layout it must have.
pub const FIRMWARE_DIR_ENV: &str = "WAYFINDER_HIL_FIRMWARE";

/// Build `example` in the board crate at `crate_dir` (relative to the
/// repository root) in release mode, with `env` set for the build, and return
/// the path of the ELF it produced.
///
/// The path comes from cargo's own `--message-format=json` report rather than
/// being assembled from a target triple and a `target/` layout, which
/// `CARGO_TARGET_DIR` and a board's `.cargo/config.toml` can each move.
///
/// With [`FIRMWARE_DIR_ENV`] set, nothing is built: the prebuilt image is
/// returned if it exists and was built with exactly `env`, and anything else is
/// an error (see the module docs).
pub fn build_example(
    crate_dir: &str,
    example: &str,
    env: &[(&str, &str)],
) -> anyhow::Result<PathBuf> {
    build_example_in(
        std::env::var_os(FIRMWARE_DIR_ENV).as_deref(),
        crate_dir,
        example,
        env,
    )
}

/// [`build_example`], with the value of [`FIRMWARE_DIR_ENV`] passed in.
fn build_example_in(
    prebuilt: Option<&OsStr>,
    crate_dir: &str,
    example: &str,
    env: &[(&str, &str)],
) -> anyhow::Result<PathBuf> {
    match prebuilt {
        Some(dir) => prebuilt_example(dir, crate_dir, example, env),
        None => cargo_build_example(crate_dir, example, env),
    }
}

/// The image for `example` in the prebuilt directory `dir`, checked against
/// the build inputs `env` it must have been built with.
pub(crate) fn prebuilt_example(
    dir: &OsStr,
    crate_dir: &str,
    example: &str,
    env: &[(&str, &str)],
) -> anyhow::Result<PathBuf> {
    anyhow::ensure!(
        !dir.is_empty(),
        "{FIRMWARE_DIR_ENV} is set but empty; it must name a directory of prebuilt images \
         (unset it to build locally)"
    );
    let board = Path::new(crate_dir)
        .file_name()
        .ok_or_else(|| anyhow::anyhow!("board crate directory {crate_dir:?} has no name"))?;
    let board_dir = Path::new(dir).join(board);
    let elf = board_dir.join(example);
    anyhow::ensure!(
        elf.is_file(),
        "no prebuilt image {} ({FIRMWARE_DIR_ENV} is set, so the harness does not build it)",
        elf.display()
    );

    let record = board_dir.join(format!("{example}.env"));
    let recorded = std::fs::read_to_string(&record).map_err(|e| {
        anyhow::anyhow!(
            "reading {}, the build inputs of {}: {e}",
            record.display(),
            elf.display()
        )
    })?;
    let mut built_with: Vec<&str> = recorded
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .collect();
    built_with.sort_unstable();
    let wanted_lines: Vec<String> = env.iter().map(|(k, v)| format!("{k}={v}")).collect();
    let mut wanted: Vec<&str> = wanted_lines.iter().map(String::as_str).collect();
    wanted.sort_unstable();
    anyhow::ensure!(
        built_with == wanted,
        "prebuilt image {} was built with [{}], but this test needs [{}]",
        elf.display(),
        built_with.join(", "),
        wanted.join(", ")
    );
    Ok(elf)
}

/// Build `example` with `cargo` in its board crate, as [`build_example`] does
/// when [`FIRMWARE_DIR_ENV`] is unset.
fn cargo_build_example(
    crate_dir: &str,
    example: &str,
    env: &[(&str, &str)],
) -> anyhow::Result<PathBuf> {
    let dir = repo_root().join(crate_dir);
    let mut command = Command::new(std::env::var_os("CARGO").unwrap_or_else(|| "cargo".into()));
    command
        .current_dir(&dir)
        .args(["build", "--release", "--locked", "--example", example])
        .arg("--message-format=json-render-diagnostics")
        .envs(env.iter().copied())
        .stderr(Stdio::inherit());
    let rendered = format!("{command:?} in {}", dir.display());
    let output = command
        .output()
        .map_err(|e| anyhow::anyhow!("running {rendered}: {e}"))?;
    if !output.status.success() {
        anyhow::bail!(
            "{rendered} exited {} (its diagnostics are above)",
            output.status
        );
    }
    executable_of(&String::from_utf8_lossy(&output.stdout), example).ok_or_else(|| {
        anyhow::anyhow!("{rendered} succeeded but reported no executable for {example:?}")
    })
}

/// The repository root, from this crate's manifest directory.
fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

/// The `executable` cargo reported for the example named `example`, from its
/// JSON message stream.
fn executable_of(stdout: &str, example: &str) -> Option<PathBuf> {
    stdout
        .lines()
        .filter_map(|line| serde_json::from_str::<serde_json::Value>(line).ok())
        .filter(|msg| msg["reason"] == "compiler-artifact")
        .filter(|msg| msg["target"]["name"] == example)
        .filter(|msg| {
            msg["target"]["kind"]
                .as_array()
                .is_some_and(|kinds| kinds.iter().any(|k| k == "example"))
        })
        .find_map(|msg| msg["executable"].as_str().map(PathBuf::from))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A board crate that does not exist, so a test that wrongly reaches
    /// `cargo` gets cargo's error rather than a real (slow) firmware build.
    const NO_SUCH_CRATE: &str = "bins/hil-no-such-board";
    const ECHO: &str = "hil_reyax_echo";
    const FREQUENCY: (&str, &str) = ("WAYFINDER_LORA_FREQUENCY_HZ", "868100000");

    /// A firmware directory holding `ECHO` for `NO_SUCH_CRATE`, built with
    /// the given environment file contents (or none).
    fn firmware_dir(build_env: Option<&str>) -> tempfile::TempDir {
        let dir = tempfile::tempdir().unwrap();
        let board = dir.path().join("hil-no-such-board");
        std::fs::create_dir(&board).unwrap();
        std::fs::write(board.join(ECHO), b"\x7fELF").unwrap();
        if let Some(contents) = build_env {
            std::fs::write(board.join(format!("{ECHO}.env")), contents).unwrap();
        }
        dir
    }

    /// Design 43 §10: with `WAYFINDER_HIL_FIRMWARE` set, the prebuilt
    /// image's path comes back and `cargo` is never run. The crate directory
    /// does not exist, so a build attempt could only have failed.
    #[test]
    fn a_firmware_dir_returns_the_prebuilt_image_without_building() {
        let dir = firmware_dir(Some("WAYFINDER_LORA_FREQUENCY_HZ=868100000\n"));
        let elf = build_example_in(
            Some(dir.path().as_os_str()),
            NO_SUCH_CRATE,
            ECHO,
            &[FREQUENCY],
        )
        .unwrap();
        assert_eq!(elf, dir.path().join("hil-no-such-board").join(ECHO));
    }

    /// An image the directory lacks is an error naming where it looked and
    /// the variable that sent it there: never a fall-back to building, which
    /// on the rig is the compile design 43 goal 3 forbids.
    #[test]
    fn a_missing_prebuilt_image_is_an_error_not_a_build() {
        let dir = tempfile::tempdir().unwrap();
        let err = build_example_in(
            Some(dir.path().as_os_str()),
            NO_SUCH_CRATE,
            ECHO,
            &[FREQUENCY],
        )
        .unwrap_err()
        .to_string();
        let expected = dir.path().join("hil-no-such-board").join(ECHO);
        assert!(err.contains(&expected.display().to_string()), "{err}");
        assert!(err.contains(FIRMWARE_DIR_ENV), "{err}");
        assert!(!err.contains("cargo"), "{err}");
    }

    /// Set but empty is a misconfigured workflow, not "unset": treating it as
    /// unset would quietly compile on the rig.
    #[test]
    fn an_empty_firmware_dir_is_an_error_not_a_build() {
        let err = build_example_in(Some(OsStr::new("")), NO_SUCH_CRATE, ECHO, &[FREQUENCY])
            .unwrap_err()
            .to_string();
        assert!(err.contains(FIRMWARE_DIR_ENV), "{err}");
        assert!(!err.contains("cargo"), "{err}");
    }

    /// A prebuilt image built for another frequency would flash and then
    /// fail as "no echo", indistinguishable from a radio fault. The image's
    /// recorded build inputs must match what the test asked for.
    #[test]
    fn a_prebuilt_image_built_with_other_inputs_is_refused() {
        let dir = firmware_dir(Some("WAYFINDER_LORA_FREQUENCY_HZ=915000000\n"));
        let err = build_example_in(
            Some(dir.path().as_os_str()),
            NO_SUCH_CRATE,
            ECHO,
            &[FREQUENCY],
        )
        .unwrap_err()
        .to_string();
        assert!(err.contains("915000000"), "{err}");
        assert!(err.contains("868100000"), "{err}");
    }

    /// An image with no record of its build inputs cannot be checked, so it
    /// is refused rather than trusted.
    #[test]
    fn a_prebuilt_image_without_its_build_env_is_refused() {
        let dir = firmware_dir(None);
        let err = build_example_in(
            Some(dir.path().as_os_str()),
            NO_SUCH_CRATE,
            ECHO,
            &[FREQUENCY],
        )
        .unwrap_err()
        .to_string();
        assert!(err.contains(&format!("{ECHO}.env")), "{err}");
    }

    /// The record is a set: order, blank lines and a trailing newline do not
    /// matter, and an image built with no inputs has an empty record.
    #[test]
    fn the_build_env_record_is_compared_as_a_set() {
        let dir = firmware_dir(Some("\nB=2\n\nA=1"));
        build_example_in(
            Some(dir.path().as_os_str()),
            NO_SUCH_CRATE,
            ECHO,
            &[("A", "1"), ("B", "2")],
        )
        .unwrap();

        let dir = firmware_dir(Some(""));
        build_example_in(Some(dir.path().as_os_str()), NO_SUCH_CRATE, ECHO, &[]).unwrap();

        // An input the image was built with but the test did not ask for is a
        // mismatch too.
        let dir = firmware_dir(Some("A=1\nB=2\n"));
        assert!(
            build_example_in(
                Some(dir.path().as_os_str()),
                NO_SUCH_CRATE,
                ECHO,
                &[("A", "1")]
            )
            .is_err()
        );
    }

    /// Trimmed from a real `cargo build --example … --message-format=json`: a
    /// dependency's artifact, then the example's, then the build summary.
    const MESSAGES: &str = r#"{"reason":"compiler-artifact","target":{"kind":["lib"],"name":"rylr998"},"executable":null}
{"reason":"compiler-artifact","target":{"kind":["example"],"name":"hil_reyax_echo"},"executable":"/w/target/thumbv7em-none-eabi/release/examples/hil_reyax_echo"}
{"reason":"build-finished","success":true}"#;

    #[test]
    fn finds_the_examples_executable() {
        assert_eq!(
            executable_of(MESSAGES, "hil_reyax_echo"),
            Some(PathBuf::from(
                "/w/target/thumbv7em-none-eabi/release/examples/hil_reyax_echo"
            ))
        );
    }

    /// A same-named library is not the example, and an absent example is
    /// `None` rather than whichever artifact came last.
    #[test]
    fn matches_only_an_example_of_that_name() {
        assert_eq!(executable_of(MESSAGES, "rylr998"), None);
        assert_eq!(executable_of(MESSAGES, "other"), None);
        assert_eq!(executable_of("not json\n", "hil_reyax_echo"), None);
    }
}
