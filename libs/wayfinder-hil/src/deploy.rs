//! Installing the build under test on a `[[host]]` (design 49).
//!
//! The rig reaches a host's binary through one SSH key whose forced command is
//! `hil-deploy-gate` (`nix/machines/hil-rig/dut/hil-deploy-gate`). The gate is
//! the contract: two verbs, a binary on stdin, and the exit statuses in
//! [`gate_exit`], which `hil deploy` turns into a verdict (design 49 §3.5).
//! The gate is a POSIX `sh` script that runs on the host, not on the rig; its
//! tests embed it and run it under `/bin/sh` against a host in a temporary
//! directory.
//!
//! What the gate guarantees, and what [`tests`] holds it to (design 49 §3.8):
//!
//! - the caller names a verb and nothing else: no path, no config, no seed;
//! - `install` refuses a file that is not an ELF for the host's own machine,
//!   or whose `--version` fails, before it touches the active binary;
//! - after every commit fault ([`gate_exit::NOT_A_BINARY`],
//!   [`gate_exit::DID_NOT_START`]) known-good is the binary running, and the
//!   active binary is never a torn file, because it is only ever replaced by a
//!   rename.

/// The most `install` reads from stdin: 64 MiB. More is refused as
/// [`gate_exit::NOT_A_BINARY`], since no binary the archive carries is that
/// large and a stream that long is not the build under test.
pub const MAX_BINARY_BYTES: u64 = 64 * 1024 * 1024;

/// The gate's exit statuses: the protocol between the rig and every host
/// (design 49 §3.5). Any status not listed here means the gate itself
/// misbehaved, which `hil deploy` treats as the rig's fault.
pub mod gate_exit {
    /// The verb went live: the new binary (`install`) or known-good
    /// (`restore`) is installed and its service restarted.
    pub const OK: i32 = 0;
    /// A usage error: no verb, an unknown verb, a verb with an argument, or
    /// an init system the gate has no arm for. The rig's fault: the rig or
    /// the host's key line called the gate wrongly.
    pub const USAGE: i32 = 64;
    /// `install` refused the upload before touching the active binary: not an
    /// ELF for this host's machine, larger than [`super::MAX_BINARY_BYTES`],
    /// or its `--version` failed. The commit's fault.
    pub const NOT_A_BINARY: i32 = 65;
    /// The new binary was installed and its service did not restart; the gate
    /// rolled back to known-good, which did. The commit's fault: the same
    /// restart path worked a moment later for a different binary.
    pub const DID_NOT_START: i32 = 70;
    /// The staging file could not be written or emptied, known-good could not
    /// be read, or the rename onto the active binary failed. The rig's fault.
    pub const IO: i32 = 74;
    /// The service did not restart on known-good either, so the restart path
    /// itself is broken (or known-good is). The rig's fault.
    pub const RESTART_BROKEN: i32 = 75;
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use std::io::Write;
    use std::os::unix::fs::PermissionsExt;
    use std::path::Path;
    use std::path::PathBuf;
    use std::process::Command;
    use std::process::Stdio;

    use super::*;

    /// The gate, as the host runs it. Its first argument is the init system
    /// (`openrc`), written in the host's root-owned key line; the verb arrives in
    /// `SSH_ORIGINAL_COMMAND`.
    const GATE: &str = include_str!("../../../nix/machines/hil-rig/dut/hil-deploy-gate");

    /// The init systems the gate has an arm for (design 49 §3.8). Every gate test
    /// runs once per arm, so a new arm is held to the same tests.
    const INIT_ARMS: &[&str] = &["openrc"];

    /// What the active binary holds before a verb runs.
    const PREVIOUS: &[u8] = b"the binary the service ran before\n";
    /// What known-good holds. Not an ELF: the gate never checks known-good,
    /// which is the operator's, and the tests tell it apart by content.
    const KNOWN_GOOD: &[u8] = b"known-good\n";

    /// A host in a temporary directory: the active binary, known-good, the
    /// staging directory, and stubs for the two privileged commands that log
    /// each call.
    struct Host {
        dir: tempfile::TempDir,
        gate: PathBuf,
        active: PathBuf,
        known_good: PathBuf,
        staging: PathBuf,
        restart: PathBuf,
        mv: PathBuf,
        log: PathBuf,
        machine: Option<String>,
    }

    /// A stub restart: logs the call and succeeds.
    const RESTART_OK: &str = "echo restart >>\"$HIL_TEST_LOG\"\n";
    /// A stub restart that only starts known-good, as a branch binary that
    /// crashes on start would make it.
    const RESTART_ONLY_KNOWN_GOOD: &str = "echo restart >>\"$HIL_TEST_LOG\"\n\
        [ \"$(cksum <\"$HIL_DEPLOY_ACTIVE\")\" = \"$(cksum <\"$HIL_DEPLOY_KNOWN_GOOD\")\" ]\n";
    /// A stub restart that never succeeds.
    const RESTART_FAILS: &str = "echo restart >>\"$HIL_TEST_LOG\"\nexit 1\n";
    /// A stub `mv` that logs its arguments and renames.
    const MV_OK: &str = "echo \"mv $*\" >>\"$HIL_TEST_LOG\"\nexec mv \"$@\"\n";
    /// A stub `mv` that fails, as `doas` refusing it would.
    const MV_FAILS: &str = "echo \"mv $*\" >>\"$HIL_TEST_LOG\"\nexit 1\n";

    fn script(path: &Path, body: &str) {
        std::fs::write(path, format!("#!/bin/sh\n{body}")).unwrap();
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755)).unwrap();
    }

    impl Host {
        fn new() -> Host {
            let dir = tempfile::tempdir().unwrap();
            let p = |name: &str| dir.path().join(name);
            let host = Host {
                gate: p("hil-deploy-gate"),
                active: p("wayfinder-tap"),
                known_good: p("known-good"),
                staging: p("staging"),
                restart: p("restart"),
                mv: p("mv"),
                log: p("log"),
                machine: None,
                dir,
            };
            std::fs::write(&host.gate, GATE).unwrap();
            std::fs::write(&host.active, PREVIOUS).unwrap();
            std::fs::write(&host.known_good, KNOWN_GOOD).unwrap();
            std::fs::create_dir(&host.staging).unwrap();
            std::fs::write(&host.log, "").unwrap();
            script(&host.restart, RESTART_OK);
            script(&host.mv, MV_OK);
            host
        }

        /// Run the gate as the host's key line would: `init` from the key
        /// line, `command` as the caller's `SSH_ORIGINAL_COMMAND`.
        fn gate(&self, init: Option<&str>, command: Option<&str>, stdin: &[u8]) -> i32 {
            let mut cmd = Command::new("/bin/sh");
            cmd.arg(&self.gate)
                .args(init)
                .current_dir(self.dir.path())
                .env("HIL_DEPLOY_ACTIVE", &self.active)
                .env("HIL_DEPLOY_KNOWN_GOOD", &self.known_good)
                .env("HIL_DEPLOY_STAGING", &self.staging)
                .env("HIL_DEPLOY_RESTART", &self.restart)
                .env("HIL_DEPLOY_MV", &self.mv)
                .env("HIL_TEST_LOG", &self.log)
                .env_remove("SSH_ORIGINAL_COMMAND")
                .stdin(Stdio::piped())
                .stdout(Stdio::null())
                .stderr(Stdio::inherit());
            if let Some(command) = command {
                cmd.env("SSH_ORIGINAL_COMMAND", command);
            }
            if let Some(machine) = &self.machine {
                cmd.env("HIL_DEPLOY_MACHINE", machine);
            }
            let mut child = cmd.spawn().unwrap();
            let mut pipe = child.stdin.take().unwrap();
            // The gate may stop reading early (an oversized upload), so a
            // broken pipe here is the gate's answer, not the test's failure.
            let _ = pipe.write_all(stdin);
            drop(pipe);
            child
                .wait()
                .unwrap()
                .code()
                .expect("the gate exited by a signal")
        }

        fn install(&self, init: &str, upload: &[u8]) -> i32 {
            self.gate(Some(init), Some("install"), upload)
        }

        fn active(&self) -> Vec<u8> {
            std::fs::read(&self.active).unwrap()
        }

        fn log(&self) -> Vec<String> {
            std::fs::read_to_string(&self.log)
                .unwrap()
                .lines()
                .map(str::to_owned)
                .collect()
        }

        fn restarts(&self) -> usize {
            self.log().iter().filter(|l| *l == "restart").count()
        }

        fn staging_is_empty(&self) -> bool {
            std::fs::read_dir(&self.staging).unwrap().next().is_none()
        }
    }

    /// An executable ELF for this machine whose `--version` exits 0
    /// (`elf("true")`) or fails (`elf("false")`) when run under the name the
    /// gate stages it as.
    ///
    /// Each candidate is tried rather than assumed, because what a machine has
    /// differs: a multicall coreutils (NixOS) dispatches on `argv[0]`, so its
    /// `true` copied to `wayfinder-tap.new` fails on every argument, while a
    /// separate coreutils `true` (Debian, CI's image) prints its version.
    /// `bash` answers `--version` under any name, and `/bin/sh` is bash on
    /// NixOS (the rig) but dash on Debian, which refuses it.
    fn elf(outcome: &str) -> Vec<u8> {
        let want_ok = match outcome {
            "true" => true,
            "false" => false,
            other => panic!("elf({other:?}): ask for \"true\" or \"false\""),
        };
        let names: &[&str] = if want_ok {
            &["true", "bash", "sh"]
        } else {
            &["false", "true"]
        };
        let mut dirs: Vec<PathBuf> = std::env::var_os("PATH")
            .map(|p| std::env::split_paths(&p).collect())
            .unwrap_or_default();
        dirs.extend(["/bin", "/usr/bin", "/run/current-system/sw/bin"].map(PathBuf::from));

        let scratch = tempfile::tempdir().unwrap();
        let staged = scratch.path().join("wayfinder-tap.new");
        for path in names
            .iter()
            .flat_map(|name| dirs.iter().map(move |dir| dir.join(name)))
        {
            let Ok(bytes) = std::fs::read(&path) else {
                continue;
            };
            if !bytes.starts_with(b"\x7fELF") {
                continue;
            }
            std::fs::write(&staged, &bytes).unwrap();
            std::fs::set_permissions(&staged, std::fs::Permissions::from_mode(0o755)).unwrap();
            let ran = Command::new(&staged)
                .arg("--version")
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status();
            if ran.is_ok_and(|s| s.success() == want_ok) {
                return bytes;
            }
        }
        panic!("no ELF on this machine whose --version under another name gives {outcome}");
    }

    /// The machine name of a host this ELF was not built for.
    fn another_machine() -> &'static str {
        if std::env::consts::ARCH == "x86_64" {
            "aarch64"
        } else {
            "x86_64"
        }
    }

    #[test]
    fn install_puts_the_upload_live_and_restarts_once() {
        for init in INIT_ARMS {
            let host = Host::new();
            let upload = elf("true");
            assert_eq!(host.install(init, &upload), gate_exit::OK, "{init}");
            assert_eq!(host.active(), upload, "{init}");
            assert_eq!(host.restarts(), 1, "{init}: {:?}", host.log());
            assert!(host.staging_is_empty(), "{init}");
            // The rename, from the staging directory onto the active binary.
            let mv = host
                .log()
                .into_iter()
                .find(|l| l.starts_with("mv "))
                .unwrap();
            assert!(
                mv.ends_with(&format!(" {}", host.active.display())),
                "{init}: {mv}"
            );
            assert!(
                mv.contains(&*host.staging.to_string_lossy()),
                "{init}: {mv}"
            );
        }
    }

    #[test]
    fn install_refuses_a_non_elf_and_leaves_the_active_binary() {
        for init in INIT_ARMS {
            let host = Host::new();
            let upload = b"#!/bin/sh\necho not a binary\n";
            assert_eq!(
                host.install(init, upload),
                gate_exit::NOT_A_BINARY,
                "{init}"
            );
            assert_eq!(host.active(), PREVIOUS, "{init}");
            assert_eq!(host.restarts(), 0, "{init}");
            assert!(host.staging_is_empty(), "{init}");
        }
    }

    #[test]
    fn install_refuses_an_elf_for_another_machine() {
        for init in INIT_ARMS {
            let mut host = Host::new();
            host.machine = Some(another_machine().to_owned());
            assert_eq!(
                host.install(init, &elf("true")),
                gate_exit::NOT_A_BINARY,
                "{init}"
            );
            assert_eq!(host.active(), PREVIOUS, "{init}");
            assert_eq!(host.restarts(), 0, "{init}");
        }
    }

    /// A `uname -m` the gate has no ELF machine number for is the rig's
    /// fault (the host is one the gate was never written for), not the
    /// commit's, so it is a usage error rather than [`gate_exit::NOT_A_BINARY`],
    /// and nothing is installed.
    #[test]
    fn install_on_a_machine_the_gate_does_not_know_is_a_usage_error() {
        for init in INIT_ARMS {
            let mut host = Host::new();
            host.machine = Some("mips".to_owned());
            assert_eq!(host.install(init, &elf("true")), gate_exit::USAGE, "{init}");
            assert_eq!(host.active(), PREVIOUS, "{init}");
            assert_eq!(host.restarts(), 0, "{init}");
            assert!(host.staging_is_empty(), "{init}");
        }
    }

    #[test]
    fn install_refuses_a_binary_whose_version_fails() {
        for init in INIT_ARMS {
            let host = Host::new();
            assert_eq!(
                host.install(init, &elf("false")),
                gate_exit::NOT_A_BINARY,
                "{init}"
            );
            assert_eq!(host.active(), PREVIOUS, "{init}");
            assert_eq!(host.restarts(), 0, "{init}");
            assert!(host.staging_is_empty(), "{init}");
        }
    }

    #[test]
    fn install_refuses_more_than_64_mib() {
        for init in INIT_ARMS {
            let host = Host::new();
            // An ELF header, so the size is the only thing wrong with it.
            let mut upload = elf("true");
            upload.resize(usize::try_from(MAX_BINARY_BYTES).unwrap() + 1, 0);
            assert_eq!(
                host.install(init, &upload),
                gate_exit::NOT_A_BINARY,
                "{init}"
            );
            assert_eq!(host.active(), PREVIOUS, "{init}");
            assert_eq!(host.restarts(), 0, "{init}");
            assert!(host.staging_is_empty(), "{init}");
        }
    }

    #[test]
    fn a_binary_that_does_not_start_is_rolled_back_to_known_good() {
        for init in INIT_ARMS {
            let host = Host::new();
            script(&host.restart, RESTART_ONLY_KNOWN_GOOD);
            assert_eq!(
                host.install(init, &elf("true")),
                gate_exit::DID_NOT_START,
                "{init}"
            );
            assert_eq!(host.active(), KNOWN_GOOD, "{init}");
            assert_eq!(host.restarts(), 2, "{init}: {:?}", host.log());
            assert!(host.staging_is_empty(), "{init}");
        }
    }

    #[test]
    fn a_restart_that_fails_for_known_good_too_is_the_rigs() {
        for init in INIT_ARMS {
            let host = Host::new();
            script(&host.restart, RESTART_FAILS);
            assert_eq!(
                host.install(init, &elf("true")),
                gate_exit::RESTART_BROKEN,
                "{init}"
            );
            // Known-good is in place even though it did not come up.
            assert_eq!(host.active(), KNOWN_GOOD, "{init}");
            assert_eq!(
                host.gate(Some(init), Some("restore"), b""),
                gate_exit::RESTART_BROKEN,
                "{init}"
            );
        }
    }

    #[test]
    fn a_failing_rename_is_the_rigs_and_leaves_the_active_binary() {
        for init in INIT_ARMS {
            let host = Host::new();
            script(&host.mv, MV_FAILS);
            assert_eq!(host.install(init, &elf("true")), gate_exit::IO, "{init}");
            assert_eq!(host.active(), PREVIOUS, "{init}");
            assert_eq!(host.restarts(), 0, "{init}");
            assert_eq!(
                host.gate(Some(init), Some("restore"), b""),
                gate_exit::IO,
                "{init}"
            );
            assert_eq!(host.active(), PREVIOUS, "{init}");
        }
    }

    #[test]
    fn an_unwritable_staging_directory_is_the_rigs() {
        for init in INIT_ARMS {
            let host = Host::new();
            // A file where the directory should be: unwritable even as root,
            // which a mode bit is not.
            std::fs::remove_dir(&host.staging).unwrap();
            std::fs::write(&host.staging, "").unwrap();
            assert_eq!(host.install(init, &elf("true")), gate_exit::IO, "{init}");
            assert_eq!(
                host.gate(Some(init), Some("restore"), b""),
                gate_exit::IO,
                "{init}"
            );
            assert_eq!(host.active(), PREVIOUS, "{init}");
            assert_eq!(host.restarts(), 0, "{init}");
        }
    }

    #[test]
    fn restore_puts_known_good_live_and_never_writes_it() {
        for init in INIT_ARMS {
            let host = Host::new();
            std::fs::set_permissions(&host.known_good, std::fs::Permissions::from_mode(0o444))
                .unwrap();
            let before = std::fs::metadata(&host.known_good).unwrap();
            assert_eq!(
                host.gate(Some(init), Some("restore"), b"ignored"),
                gate_exit::OK,
                "{init}"
            );
            assert_eq!(host.active(), KNOWN_GOOD, "{init}");
            assert_eq!(host.restarts(), 1, "{init}");
            assert!(host.staging_is_empty(), "{init}");
            // Copied, not renamed away: known-good is where it was, as it was.
            let after = std::fs::metadata(&host.known_good).unwrap();
            assert_eq!(std::fs::read(&host.known_good).unwrap(), KNOWN_GOOD);
            assert_eq!(before.permissions(), after.permissions(), "{init}");
            assert_eq!(before.modified().unwrap(), after.modified().unwrap());
        }
    }

    #[test]
    fn a_missing_known_good_is_the_rigs() {
        for init in INIT_ARMS {
            let host = Host::new();
            std::fs::remove_file(&host.known_good).unwrap();
            assert_eq!(
                host.gate(Some(init), Some("restore"), b""),
                gate_exit::IO,
                "{init}"
            );
            assert_eq!(host.active(), PREVIOUS, "{init}");
            assert_eq!(host.restarts(), 0, "{init}");
        }
    }

    #[test]
    fn the_caller_names_a_verb_and_nothing_else() {
        for init in INIT_ARMS {
            let host = Host::new();
            for command in [
                None,
                Some(""),
                Some("   "),
                Some("upgrade"),
                Some("INSTALL"),
                Some("install /etc/passwd"),
                Some("restore now"),
                Some("install; reboot"),
                Some("$(reboot)"),
                Some("*"),
            ] {
                assert_eq!(
                    host.gate(Some(init), command, &elf("true")),
                    gate_exit::USAGE,
                    "{init}: {command:?}"
                );
            }
            assert_eq!(host.active(), PREVIOUS, "{init}");
            assert_eq!(host.restarts(), 0, "{init}: {:?}", host.log());
        }
    }

    #[test]
    fn an_init_system_without_an_arm_is_a_usage_error() {
        let host = Host::new();
        for init in [None, Some("systemd"), Some(""), Some("openrc extra")] {
            assert_eq!(
                host.gate(init, Some("restore"), b""),
                gate_exit::USAGE,
                "{init:?}"
            );
        }
        assert_eq!(host.active(), PREVIOUS);
        assert_eq!(host.restarts(), 0);
    }

    #[test]
    fn a_second_init_argument_is_a_usage_error() {
        let host = Host::new();
        let mut cmd = Command::new("/bin/sh");
        let status = cmd
            .arg(&host.gate)
            .args(["openrc", "systemd"])
            .env("SSH_ORIGINAL_COMMAND", "restore")
            .env("HIL_DEPLOY_ACTIVE", &host.active)
            .env("HIL_DEPLOY_KNOWN_GOOD", &host.known_good)
            .env("HIL_DEPLOY_STAGING", &host.staging)
            .env("HIL_DEPLOY_RESTART", &host.restart)
            .env("HIL_DEPLOY_MV", &host.mv)
            .env("HIL_TEST_LOG", &host.log)
            .stdin(Stdio::null())
            .status()
            .unwrap();
        assert_eq!(status.code(), Some(gate_exit::USAGE));
        assert_eq!(host.restarts(), 0);
    }

    #[test]
    fn a_leftover_in_staging_is_cleared_before_a_verb() {
        for init in INIT_ARMS {
            let host = Host::new();
            std::fs::write(host.staging.join("wayfinder-tap.new"), b"stale").unwrap();
            std::fs::write(host.staging.join(".hidden"), b"stale").unwrap();
            assert_eq!(
                host.install(init, b"not an elf"),
                gate_exit::NOT_A_BINARY,
                "{init}"
            );
            assert!(host.staging_is_empty(), "{init}");
        }
    }
}
