use std::io::Write;
use std::path::PathBuf;
use std::process::{Command, Output, Stdio};

pub fn get_target_bin_path() -> PathBuf {
    let path = PathBuf::from(env!("CARGO_BIN_EXE_bip380"));
    assert!(path.exists(), "Binary not found at {:?}", path);
    path
}

pub fn run(args: &[&str], stdin_input: Option<&str>) -> Output {
    let mut cmd = Command::new("target/debug/bip380");
    cmd.args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    let mut child = cmd.spawn().expect("Failed to start process");
    if let Some(input) = stdin_input {
        let stdin = child.stdin.as_mut().expect("Failed to open stdin");
        stdin
            .write_all(input.as_bytes())
            .expect("Failed to write to stdin");
    }

    child.wait_with_output().expect("Failed to read output")
}

pub fn assert_success(output: &Output) {
    assert!(
        output.status.success(),
        "Command failed:\nSTDOUT:\n{}\nSTDERR:\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

pub fn assert_failure(output: &Output) {
    assert!(
        !output.status.success(),
        "Command succeeded but was expected to fail:\nSTDOUT:\n{}\nSTDERR:\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        !output.stderr.is_empty(),
        "Expected error message on stderr but got none:\nSTDOUT:\n{}\nSTDERR:\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(output.status.code(), Some(1), "Expected exit code 1");
}

pub fn assert_exact_output(output: &Output, expected: &str) {
    let stdout = String::from_utf8_lossy(&output.stdout).trim().to_string();
    assert_eq!(
        stdout, expected,
        "Output did not match exactly\nExpected: '{}'\nGot: '{}'",
        expected, stdout
    );
}
