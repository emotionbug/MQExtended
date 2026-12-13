//! One disposable Unix-socket database per fixture. Never connect to an operator's DB.
use std::{
    path::PathBuf,
    process::{Command, Stdio},
};

pub(crate) struct Postgres {
    root: tempfile::TempDir,
    bin: PathBuf,
}
impl Postgres {
    pub(crate) fn start(parent: &std::path::Path) -> Self {
        let bin = std::env::var_os("MOSQUITTO_AUTH_PLUG_POSTGRES")
            .map(PathBuf::from)
            .unwrap_or_else(|| {
                let out = Command::new("pg_config")
                    .arg("--bindir")
                    .output()
                    .expect("install PostgreSQL server for shared database tests");
                PathBuf::from(String::from_utf8(out.stdout).unwrap().trim())
            });
        let root = tempfile::tempdir_in(parent.canonicalize().unwrap()).unwrap();
        let socket = root.path().display();
        let run = |name: &str, args: &[&str]| {
            assert!(
                Command::new(bin.join(name))
                    .current_dir(root.path())
                    .args(args)
                    .stdout(Stdio::null())
                    .status()
                    .unwrap()
                    .success(),
                "{name} failed"
            );
        };
        run(
            "initdb",
            &[
                "-D",
                "pg",
                "-U",
                "mqx",
                "--no-locale",
                "-E",
                "UTF8",
                "--auth-host=reject",
                "--auth-local=trust",
                "--no-sync",
            ],
        );
        std::fs::write(
            root.path().join("connection"),
            format!("host={socket} user=mqx dbname=postgres sslmode=disable"),
        )
        .unwrap();
        run(
            "pg_ctl",
            &[
                "-D",
                "pg",
                "-o",
                &format!("-h '' -k {socket}"),
                "-l",
                "server.log",
                "-w",
                "start",
            ],
        );
        Self { root, bin }
    }
    pub(crate) fn connection_file(&self) -> PathBuf {
        self.root.path().join("connection")
    }
}
impl Drop for Postgres {
    fn drop(&mut self) {
        let _ = Command::new(self.bin.join("pg_ctl"))
            .current_dir(self.root.path())
            .args(["-D", "pg", "-m", "immediate", "-w", "stop"])
            .stdout(Stdio::null())
            .status();
    }
}
