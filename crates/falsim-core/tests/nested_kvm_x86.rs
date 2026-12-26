//! End-to-end x86_64 deterministic nested KVM integration tests.
//!
//! Verifies L1 `nested_kvm=true` (AMD SVM / Intel VMX) executing an L2 64-bit
//! guest via `/dev/kvm`, including:
//!   - L2 CPUID determinism (emulated TSC + TSC-deadline advertised; RDRAND,
//!     RDSEED, VMX, SVM, PMU hidden)
//!   - Hardware-intercepted L2 RDTSC backed by Falsim's deterministic 1 GHz clock
//!   - L2 LAPIC one-shot timer + HLT -> L1 hrtimer -> L0 virtual-time fast-forward
//!   - Mid-L2 live `snapshot()` / `restore()` AND on-disk `.csnap` v13 reopen
//!   - Full `replay(CompareMachine::Every)` across L0 keyframes (including
//!     `kvm_nested_state`, MSRs, registers, and guest RAM)
//!   - Multi-run bit-for-bit determinism (`trace_hash` and L2 `RDTSC` outputs)
//!   - L2 vCPUs that spin with PAUSE, for each other or for an L1 thread
//!   - Probes, marks and output of an L2 guest, by the Falsim hypercalls
//!   - Optional full Linux L2 boot (Nested Falsim) when `FALSIM_LINUX_BIN` is set
//!
//! Tests require Linux x86_64 with `/dev/kvm`, nested virtualization enabled
//! (`kvm_amd.nested=1` or `kvm_intel.nested=1`), `FALSIM_KERNEL` and
//! `FALSIM_INITRD`. A test skips when one is missing, or fails when
//! `FALSIM_REQUIRE_NESTED_KVM=1` is set, as CI does. Past those, a missing C
//! compiler (`cc`, linking statically) or `mkfs.erofs` always fails.

#![cfg(all(target_os = "linux", target_arch = "x86_64"))]

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use falsim_core::cluster::{ClusterRun, ClusterRunOptions};
use falsim_core::cluster_session::{ClusterSession, LogStream};
use falsim_core::run::{CompareMachine, Keyframes};
use falsim_core::{Guest, Home};
use falsim_trace::cluster::{ClusterSpecFile, NetworkSpecFile, NodeSpecFile};
use falsim_vmm::cpu::{self, Nested};
use falsim_vmm::{ClockSource, CpuModel};

static TMP_SEQ: AtomicU64 = AtomicU64::new(1);

struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "falsim-nested-x86-{tag}-{}-{seq}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create temp dir");
        Self(dir)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// Notes that a test cannot run here, and why. Where the tests are meant to
/// run, `FALSIM_REQUIRE_NESTED_KVM=1` makes that a failure, so that a host that
/// lost a requirement does not pass by running nothing.
fn skip<T>(reason: &str) -> Option<T> {
    let required = std::env::var("FALSIM_REQUIRE_NESTED_KVM").is_ok_and(|v| v == "1");
    assert!(!required, "FALSIM_REQUIRE_NESTED_KVM=1, but {reason}");
    eprintln!("skipped: {reason}");
    None
}

fn require_x86_nested_kvm_and_guest() -> Option<(Guest, CpuModel)> {
    let Ok(kvm) = falsim_vmm::kvm::open() else {
        return skip("/dev/kvm is unavailable");
    };
    let Ok(guest) = Guest::from_env() else {
        return skip("FALSIM_KERNEL and FALSIM_INITRD do not name a guest");
    };
    let host_cpuid = match cpu::cpuid(&kvm, CpuModel::Host, Nested::NEW) {
        Ok(cpuid) => cpuid,
        Err(err) => {
            return skip(&format!("the host does not support x86_64 nested KVM: {err}"));
        }
    };
    let is_amd = host_cpuid
        .as_slice()
        .iter()
        .find(|e| e.function == 0 && e.index == 0)
        .is_some_and(|e| e.ebx == u32::from_le_bytes(*b"Auth"));
    let cpu = match cpu::default_model(&kvm) {
        Ok(default_cpu) if is_amd => {
            // On AMD hosts that support the default fixed model, v3/v3-compat
            // nested_kvm MUST work without falling back to --cpu host.
            cpu::check_nested(&kvm, default_cpu)
                .expect("default fixed CPU model must support nested_kvm on AMD KVM");
            cpu::cpuid(&kvm, default_cpu, Nested::NEW)
                .expect("default fixed CPUID must build with nested_kvm on AMD KVM");
            default_cpu
        }
        Ok(default_cpu) if cpu::cpuid(&kvm, default_cpu, Nested::NEW).is_ok() => default_cpu,
        _ => CpuModel::Host,
    };
    Some((guest, cpu))
}

fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

/// Compiles `tests/guest/<name>.c` into the node's root, as `/<name>`.
fn compile_l2_program(root: &Path, name: &str) {
    let cc = std::env::var("CC").unwrap_or_else(|_| "cc".to_string());
    let status = Command::new(&cc)
        .args(["-O2", "-static", "-pthread", "-Wall", "-Wextra"])
        .arg("-I")
        .arg(repo_root().join("sdk/c"))
        .arg("-I")
        .arg(repo_root().join("guest/linux"))
        .arg("-o")
        .arg(root.join(name))
        .arg(repo_root().join(format!("crates/falsim-core/tests/guest/{name}.c")))
        .status()
        .unwrap_or_else(|e| panic!("running {cc}: {e}"));
    assert!(status.success(), "{cc} failed compiling {name}.c");
}

fn l2_program_spec(root: &Path, program: &str) -> ClusterSpecFile {
    ClusterSpecFile {
        name: format!("nested-kvm-x86-{program}"),
        mem_mib: Some(256),
        cores: Some(1),
        stop_when: Some("driver".into()),
        max_virtual_ms: Some(30_000),
        slice_us: Some(500),
        packages: Vec::new(),
        network: NetworkSpecFile {
            subnet: Some("10.0.0.0/24".into()),
            latency_ms: Some(1),
            ..NetworkSpecFile::default()
        },
        faults: Vec::new(),
        nemesis: None,
        nodes: vec![
            NodeSpecFile {
                name: "l1".into(),
                ip: Some("10.0.0.1".into()),
                root: Some(root.to_path_buf()),
                image: None,
                packages: Vec::new(),
                entrypoint: None,
                cwd: None,
                command: vec![format!("/{program}")],
                env: Vec::new(),
                uid: None,
                gid: None,
                mem_mib: Some(256),
                cores: Some(1),
                clock_skew_ms: 0,
                clock_drift_ppm: 0,
                role: Some("driver".into()),
                zone: None,
                rack: None,
                dc: None,
                display: false,
                display_width: None,
                display_height: None,
                disk_mib: None,
                disk_image: None,
                disk_mount: None,
                nested_kvm: true,
                files: Vec::new(),
                aliases: Vec::new(),
                extra_hosts: Vec::new(),
            },
            NodeSpecFile {
                name: "peer".into(),
                ip: Some("10.0.0.2".into()),
                root: None,
                image: None,
                packages: Vec::new(),
                entrypoint: None,
                cwd: None,
                command: vec!["/bin/sh".into(), "-c".into(), "echo PEER_UP; sleep 10".into()],
                env: Vec::new(),
                uid: None,
                gid: None,
                mem_mib: Some(128),
                cores: Some(1),
                clock_skew_ms: 0,
                clock_drift_ppm: 0,
                role: Some("service".into()),
                zone: None,
                rack: None,
                dc: None,
                display: false,
                display_width: None,
                display_height: None,
                disk_mib: None,
                disk_image: None,
                disk_mount: None,
                nested_kvm: false,
                files: Vec::new(),
                aliases: Vec::new(),
                extra_hosts: Vec::new(),
            },
        ],
    }
}

fn assert_probe_lines(lines: &[String]) {
    let joined = lines.join("\n");
    assert!(
        lines.iter().any(|l| l.contains("L2_CPUID_OK")),
        "missing L2_CPUID_OK:\n{joined}"
    );
    assert!(
        lines.iter().any(|l| l.contains("L2_IO_MARK=0x41")),
        "missing L2_IO_MARK=0x41:\n{joined}"
    );
    assert!(
        lines.iter().any(|l| l.starts_with("L2_MSR_TSC=")),
        "missing L2_MSR_TSC:\n{joined}"
    );
    assert!(
        lines.iter().any(|l| l.contains("L2_IRQ_COUNT=1")),
        "missing L2_IRQ_COUNT=1:\n{joined}"
    );
    assert!(
        lines.iter().any(|l| l.contains("L2_X86_PROBE_OK")),
        "missing L2_X86_PROBE_OK:\n{joined}"
    );
}

/// Replays `run` from boot and compares the whole machine at each of its
/// keyframes.
fn assert_replays_identically(run: &ClusterRun, home: &Home, what: &str) {
    let replayed = run.replay(home, CompareMachine::Every).expect("replay");
    assert!(replayed.identical, "the replay of {what} differs: {replayed:?}");
    assert!(
        replayed.keyframes_compared > 0,
        "the replay of {what} compared no keyframe"
    );
}

/// Runs an L2 test program through every way a run can be cut and repeated:
/// a live snapshot `mid_l2_ns` in, restored in place and from disk, a replay,
/// and a second run from scratch. All must print the same lines, which
/// `check` reads, with the session as the program leaves it.
fn assert_l2_program_is_deterministic(
    program: &str,
    mid_l2_ns: u64,
    check: impl Fn(&ClusterSession, &[String]),
) {
    let Some((guest, cpu)) = require_x86_nested_kvm_and_guest() else {
        return;
    };

    let root_dir = TempDir::new(program);
    compile_l2_program(&root_dir.0, program);
    let spec = l2_program_spec(&root_dir.0, program);

    let opts = ClusterRunOptions {
        seed: 42,
        schedule: 0,
        epoch: Some(1_700_000_000),
        cpu,
        clock: ClockSource::Exits,
        keyframes: Keyframes::Take,
        echo: false,
        ..ClusterRunOptions::default()
    };

    // Run 1: live mid-L2 snapshot + on-disk .csnap v13 save/reopen + replay(Every).
    let home1_dir = TempDir::new("home1");
    let home1 = Home::at(home1_dir.0.clone()).expect("home1");
    let snap_path = home1_dir.0.join("mid-l2.csnap");

    let mut session = ClusterSession::start(
        home1.clone(),
        &guest,
        &spec,
        Path::new("."),
        &opts,
    )
    .expect("start nested_kvm cluster session");

    // Capture a pre-L2 snapshot before L1 enters nested virtualization.
    let (pre_l2_label, _, _) = session
        .snapshot(Some("pre-l2".into()))
        .expect("pre-L2 in-memory snapshot");

    // Advance into L1+L2 execution, capture both in-memory and on-disk v13
    // snapshots, then restore back to pre-L2 in place. Deterministic live
    // KVM_STATE_NESTED_GUEST_MODE -> non-nested and GUEST_MODE -> GUEST_MODE
    // in-place rewind assertions live in
    // falsim_vmm::machine_tests::nested_svm_live_guest_mode_in_place_restore_and_rewind.
    let _ = session
        .advance(Some(mid_l2_ns), None, Some(Duration::from_secs(30)))
        .expect("advance into L2");
    let (snap_label, _, _) = session
        .snapshot(Some("mid-l2".into()))
        .expect("in-memory snapshot");
    let _ = session
        .save_snapshot(Some("mid-l2-disk".into()), &snap_path)
        .expect("save v13 snapshot to disk");

    // In-place restore back to pre-L2 state and re-run to completion.
    session
        .restore(&pre_l2_label)
        .expect("restore live mid-L2 -> pre-L2 in place");
    let exit_pre = session
        .wait_exit(Some("l1"), Some(15_000_000_000), Some(Duration::from_secs(30)))
        .expect("wait_exit after mid-L2 -> pre-L2 restore");
    let (out1, _) = session.logs("l1", LogStream::Output, 0).expect("logs 1");
    let (con1, _) = session.logs("l1", LogStream::Console, 0).expect("console 1");
    assert_eq!(
        exit_pre.exit_code,
        Some(0),
        "l1 failed after mid-L2 -> pre-L2 restore: {exit_pre:?}\noutput:\n{}\nconsole:\n{}",
        out1.join("\n"),
        con1.join("\n")
    );
    check(&session, &out1);

    // Restore in-memory mid-L2 snapshot and verify identical L2 RDTSC, RDMSR & output.
    session.restore(&snap_label).expect("restore in-memory snapshot");
    let exit2 = session
        .wait_exit(Some("l1"), Some(15_000_000_000), Some(Duration::from_secs(30)))
        .expect("wait_exit after restore");
    assert_eq!(exit2.exit_code, Some(0), "l1 post-restore failed: {exit2:?}");
    let (out2, _) = session.logs("l1", LogStream::Output, 0).expect("logs 2");
    assert_eq!(out1, out2, "in-memory snapshot/restore diverged");

    let run1 = session.finish(Some(true), None).expect("finish run 1");
    assert!(run1.manifest.verdict.passed());

    // Reopen saved on-disk v13 snapshot in a fresh session and verify identical output.
    let mut reopened = ClusterSession::start_from_snapshot(
        home1.clone(),
        &snap_path,
        Some("nested-kvm-x86-reopened".into()),
        Keyframes::Take,
        false,
    )
    .expect("reopen saved v13 snapshot");
    let exit3 = reopened
        .wait_exit(Some("l1"), Some(15_000_000_000), Some(Duration::from_secs(30)))
        .expect("wait_exit reopened");
    assert_eq!(exit3.exit_code, Some(0), "reopened l1 failed: {exit3:?}");
    let (out3, _) = reopened.logs("l1", LogStream::Output, 0).expect("logs 3");
    assert_eq!(out1, out3, "on-disk .csnap v13 restore diverged");
    drop(reopened);

    // Whole-machine bit-for-bit replay across every L0 keyframe (including nested_state).
    assert_replays_identically(&run1, &home1, "a run restored in place");

    // Run 2: completely independent run with identical seed/epoch must match bit-for-bit.
    let home2_dir = TempDir::new("home2");
    let home2 = Home::at(home2_dir.0.clone()).expect("home2");
    let mut session2 = ClusterSession::start(
        home2.clone(),
        &guest,
        &spec,
        Path::new("."),
        &opts,
    )
    .expect("start second nested_kvm cluster session");
    let exit_b = session2
        .wait_exit(Some("l1"), Some(15_000_000_000), Some(Duration::from_secs(30)))
        .expect("wait_exit run 2");
    assert_eq!(exit_b.exit_code, Some(0));
    let (out_b, _) = session2.logs("l1", LogStream::Output, 0).expect("logs run 2");
    assert_eq!(out1, out_b, "independent runs produced different L2 outputs");
    let run2 = session2.finish(Some(true), None).expect("finish run 2");
    assert_eq!(
        run1.manifest.trace_hash, run2.manifest.trace_hash,
        "independent x86_64 nested_kvm runs had different trace hashes"
    );
    assert_replays_identically(&run2, &home2, "a run that was never restored");
}

#[test]
fn nested_kvm_x86_l2_probe_determinism_snapshot_and_replay() {
    assert_l2_program_is_deterministic("l2_x86_probe", 20_000_000, |_, lines| {
        assert_probe_lines(lines);
    });
}

/// An inner guest that spins, for a thread of the node or for another of its
/// own vCPUs, leaves the node its time: the clock moves, and what the guest
/// waits for gets to run.
#[test]
fn nested_kvm_x86_l2_spins_let_the_node_run() {
    assert_l2_program_is_deterministic("l2_x86_spin", 10_000_000, |_, lines| {
        assert!(
            lines.iter().any(|l| l == "L2_X86_SPIN_OK"),
            "missing L2_X86_SPIN_OK:\n{}",
            lines.join("\n")
        );
    });
}

/// An inner guest reaches the node's SDK by itself: its probe hits count in
/// the node's coverage, and its marks and output are the node's.
#[test]
fn nested_kvm_x86_l2_uses_the_nodes_sdk() {
    assert_l2_program_is_deterministic("l2_x86_sdk", 2_000_000, |session, lines| {
        let all = lines.join("\n");
        assert!(lines.iter().any(|l| l == "L2_SAYS_HELLO"), "missing L2_SAYS_HELLO:\n{all}");
        assert!(
            lines.iter().any(|l| l.starts_with("L2_X86_SDK_OK ")),
            "missing L2_X86_SDK_OK:\n{all}"
        );
        let probes = session.probes().expect("probes");
        assert_eq!(probes.get("l2_sdk_probe"), Some(&1001), "{probes:?}");
        let (marks, _) = session.logs("l1", LogStream::Mark, 0).expect("marks");
        assert!(
            marks.iter().any(|m| m == "falsim-sdk 1 sometimes hit l2_sdk_mark"),
            "the inner guest's mark is missing: {marks:?}"
        );
    });
}

fn install_busybox_from_initrd(initrd: &Path, root_dir: &Path) {
    let bin_dir = root_dir.join("bin");
    fs::create_dir_all(&bin_dir).expect("create /bin");
    fs::create_dir_all(root_dir.join("tmp")).expect("create /tmp");
    let extract = TempDir::new("initrd-busybox");
    let initrd_file = fs::File::open(initrd).expect("open initrd");
    let status = Command::new("cpio")
        .args(["-id", "--quiet", "falsim/tools/busybox", "./falsim/tools/busybox"])
        .current_dir(&extract.0)
        .stdin(initrd_file)
        .status()
        .expect("run cpio to extract busybox from initrd");
    assert!(status.success(), "cpio extract busybox failed: {status}");
    let extracted = extract.0.join("falsim/tools/busybox");
    let dst = bin_dir.join("busybox");
    fs::copy(&extracted, &dst).expect("copy busybox into /bin/busybox");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&dst, fs::Permissions::from_mode(0o755))
            .expect("chmod busybox");
        for applet in [
            "sh", "cat", "echo", "test", "ls", "mkdir", "rm", "sleep", "basename", "uname",
        ] {
            std::os::unix::fs::symlink("busybox", bin_dir.join(applet))
                .expect("symlink busybox applet");
        }
    }
}

#[test]
fn nested_kvm_x86_full_linux_l2_nested_falsim() {
    let Some((guest, cpu)) = require_x86_nested_kvm_and_guest() else {
        return;
    };
    let Some(linux_bin) = std::env::var_os("FALSIM_LINUX_BIN")
        .map(PathBuf::from)
        .or_else(|| skip("FALSIM_LINUX_BIN does not name a static x86_64 falsim binary"))
    else {
        return;
    };
    assert!(
        linux_bin.exists(),
        "FALSIM_LINUX_BIN does not exist: {}",
        linux_bin.display()
    );

    let root_dir = TempDir::new("nested-falsim-root");
    install_busybox_from_initrd(&guest.initrd, &root_dir.0);
    let opt_nested = root_dir.0.join("opt/nested");
    fs::create_dir_all(&opt_nested).expect("create /opt/nested");
    let falsim_dst = opt_nested.join("falsim");
    fs::copy(&linux_bin, &falsim_dst).expect("copy static falsim");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&falsim_dst, fs::Permissions::from_mode(0o755))
            .expect("chmod static falsim");
    }
    fs::copy(&guest.kernel, opt_nested.join("vmlinux")).expect("copy guest vmlinux");
    fs::copy(&guest.initrd, opt_nested.join("initrd")).expect("copy guest initrd");

    // Pack a tiny busybox EROFS root for the inner L2 VM so L1 does not need mkfs.erofs.
    let l2_root = TempDir::new("l2-busybox-root");
    install_busybox_from_initrd(&guest.initrd, &l2_root.0);
    for d in ["dev", "proc", "sys", "tmp"] {
        fs::create_dir_all(l2_root.0.join(d)).expect("create l2 root dir");
    }
    let l2_erofs = opt_nested.join("busybox.erofs");
    let erofs_out = Command::new("mkfs.erofs")
        .arg(&l2_erofs)
        .arg(&l2_root.0)
        .output()
        .expect("run mkfs.erofs for l2 root");
    assert!(
        erofs_out.status.success(),
        "mkfs.erofs failed: {}",
        String::from_utf8_lossy(&erofs_out.stderr)
    );

    let script = include_str!("guest/nested_falsim_x86.sh");
    let spec = ClusterSpecFile {
        name: "nested-falsim-x86".into(),
        mem_mib: Some(512),
        cores: Some(1),
        stop_when: Some("driver".into()),
        max_virtual_ms: Some(120_000),
        slice_us: Some(500),
        packages: Vec::new(),
        network: NetworkSpecFile {
            subnet: Some("10.0.0.0/24".into()),
            latency_ms: Some(1),
            ..NetworkSpecFile::default()
        },
        faults: Vec::new(),
        nemesis: None,
        nodes: vec![NodeSpecFile {
            name: "l1".into(),
            ip: Some("10.0.0.1".into()),
            root: Some(root_dir.0.clone()),
            image: None,
            packages: Vec::new(),
            entrypoint: None,
            cwd: None,
            command: vec!["/bin/sh".into(), "/tmp/nested_falsim_x86.sh".into()],
            env: vec![format!("FALSIM_L2_CPU={}", cpu.cli_name())],
            uid: None,
            gid: None,
            mem_mib: Some(512),
            cores: Some(1),
            clock_skew_ms: 0,
            clock_drift_ppm: 0,
            role: Some("driver".into()),
            zone: None,
            rack: None,
            dc: None,
            display: false,
            display_width: None,
            display_height: None,
            disk_mib: None,
            disk_image: None,
            disk_mount: None,
            nested_kvm: true,
            files: vec![falsim_trace::cluster::NodeFileSpec {
                path: "/tmp/nested_falsim_x86.sh".into(),
                contents: script.into(),
                mode: None,
            }],
            aliases: Vec::new(),
            extra_hosts: Vec::new(),
        }],
    };

    let home_dir = TempDir::new("nested-falsim-home");
    let home = Home::at(home_dir.0.clone()).expect("home");
    let opts = ClusterRunOptions {
        seed: 42,
        schedule: 0,
        epoch: Some(1_700_000_000),
        cpu,
        clock: ClockSource::Exits,
        keyframes: Keyframes::Take,
        echo: false,
        ..ClusterRunOptions::default()
    };

    let mut session = ClusterSession::start(home.clone(), &guest, &spec, Path::new("."), &opts)
        .expect("start nested falsim session");
    let exit = session
        .wait_exit(
            Some("l1"),
            Some(90_000_000_000),
            Some(Duration::from_secs(120)),
        )
        .expect("wait_exit nested falsim");
    let (out, _) = session.logs("l1", LogStream::Output, 0).expect("output");
    let (err, _) = session.logs("l1", LogStream::Console, 0).expect("console");
    assert_eq!(
        exit.exit_code,
        Some(0),
        "nested falsim L1 failed: {exit:?}\nstdout:\n{}\nstderr:\n{}",
        out.join("\n"),
        err.join("\n")
    );
    assert!(
        out.iter().any(|l| l.contains("L2_LINUX_KERNEL_OK")),
        "missing L2_LINUX_KERNEL_OK:\n{}",
        out.join("\n")
    );
    assert!(
        out.iter().any(|l| l.contains("L2_NESTED_FALSIM_X86_OK")),
        "missing L2_NESTED_FALSIM_X86_OK:\n{}",
        out.join("\n")
    );

    let run = session.finish(Some(true), None).expect("finish");
    let replayed = run
        .replay(&home, CompareMachine::Every)
        .expect("outer replay(Every)");
    assert!(
        replayed.identical,
        "outer L0 replay(Every) of full Linux L2 boot diverged: {replayed:?}"
    );
}
