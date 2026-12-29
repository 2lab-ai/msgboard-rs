//! Launch an isolated CLI process with real storage. Set MSGBOARD_TEST_PYTHON
//! to run the upstream server on the same Rust-initialized database.
use msgboard::client::Client;
use serde_json::{Value, json};
use std::{
    fs,
    io::{BufRead, BufReader},
    process::{Child, Command, Stdio},
    time::Duration,
};

pub struct Board {
    child: Child,
    pub dir: tempfile::TempDir,
}

impl Drop for Board {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

impl Board {
    pub fn launch() -> anyhow::Result<(Self, Client)> {
        let dir = tempfile::tempdir()?;
        let bin = env!("CARGO_BIN_EXE_msgboard");
        let status = Command::new(bin)
            .args(["init", "--data-dir"])
            .arg(dir.path())
            .stdout(Stdio::null())
            .status()?;
        anyhow::ensure!(status.success(), "board initialization failed");
        let token = fs::read_to_string(dir.path().join("operator.token"))?;
        let mut server = if let Some(python) = std::env::var_os("MSGBOARD_TEST_PYTHON") {
            let mut cmd = Command::new(python);
            cmd.args([
                "-u",
                "-c",
                r#"
import sys, threading
from msgboard.local import ThreadedServer
with ThreadedServer(sys.argv[1]) as board:
    print(board.url)
    threading.Event().wait()
"#,
            ]);
            cmd
        } else {
            let mut cmd = Command::new(bin);
            cmd.args(["serve", "--port", "0", "--data-dir"]);
            cmd
        };
        let child = server.arg(dir.path()).stdout(Stdio::piped()).spawn()?;
        let mut board = Self { child, dir };
        let setup = board.connect(token.trim())?;
        let owner = join(
            &setup,
            json!({"kind":"human","role":"admin","claim_operator":true}),
            "owner",
        )?;
        assert_eq!(setup.me().unwrap_err().status, 401);
        Ok((board, owner))
    }

    fn connect(&mut self, token: &str) -> anyhow::Result<Client> {
        let mut url = String::new();
        BufReader::new(self.child.stdout.take().unwrap()).read_line(&mut url)?;
        let client = Client::new(url.trim(), token)?;
        client.wait_ready(Duration::from_secs(5), Duration::from_millis(20))?;
        Ok(client)
    }

    #[allow(dead_code)]
    pub fn recover(&mut self, token: &str) -> anyhow::Result<Client> {
        self.child.kill()?;
        self.child.wait()?;
        self.child = Command::new(env!("CARGO_BIN_EXE_msgboard"))
            .args(["serve", "--port", "0", "--data-dir"])
            .arg(self.dir.path())
            .stdout(Stdio::piped())
            .spawn()?;
        self.connect(token)
    }
}

pub fn join(owner: &Client, fields: Value, name: &str) -> anyhow::Result<Client> {
    let invite = owner.create_invite(fields)?;
    Ok(Client::join(
        owner.base_url(),
        invite["code"].as_str().unwrap(),
        Some(name),
        None,
    )?)
}
