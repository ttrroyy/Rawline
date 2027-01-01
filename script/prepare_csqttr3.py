"""csqttr 3.0.0 (Afteroid/csqttr): its backend/ is a library of a phone app. Make it the client program the qWDTT bridge
starts, as the other CSQTT engines are: the private configuration in, log lines and events out, orders on stdin.

usage: prepare_csqttr3.py <csqttr checkout>   -> rust-client/ with main.rs in it

Its handshake is not csqttr 2.5.3's (a device id and CSQTT-WIRE-3 in GETCONF), so each release has a client of its own."""
from pathlib import Path
import subprocess
import sys

REVISION = "8cc217a2c486c5bd69ae845be1d8f9f33e332c26"  # v3.0.0
root = Path(sys.argv[1])
assert subprocess.check_output(["git", "-C", str(root), "rev-parse", "HEAD"], text=True).strip() == REVISION
client = root / "rust-client"
(root / "backend").rename(client)


def edit(name, *pairs):
    path = client / name
    text = path.read_text(encoding="utf-8")
    for before, after in pairs:
        assert text.count(before) == 1, f"{name}: {before!r} changed upstream"
        text = text.replace(before, after, 1)
    path.write_text(text, encoding="utf-8", newline="\n")


(client / "lib.rs").rename(client / "main.rs")
edit("Cargo.toml", ('[lib]\nname = "csqtt_core"\npath = "lib.rs"\n', '[[bin]]\nname = "client"\npath = "main.rs"\n'))
edit("main.rs",
     # The app always asks for AUTO; our profiles have the choice.
     ("        srtp_mode: SrtpMode::Auto,\n", "        srtp_mode: SrtpMode::parse(&arguments.srtp_mode)?,\n"),
     ("    pub turn_transport: String,\n", "    pub turn_transport: String,\n    pub srtp_mode: String,\n"),
     ('            turn_transport: "udp".to_string(),\n',
      '            turn_transport: "udp".to_string(),\n            srtp_mode: "auto".to_string(),\n'),
     # Its own tunnel is never used here: no look-ups of VK's addresses every 15 s for its routes, and names are still
     # looked up over the real network once the tunnel is up.
     ('    #[cfg(any(windows, target_os = "linux"))]\n    schedule_vk_endpoint_excludes(cancel.clone());\n', ""),
     ("                dns::mark_tunnel_active();\n", ""),
     # The receiver of Android's tunnel is tested on Linux too.
     ('#[cfg(target_os = "android")]\n', '#[cfg(any(target_os = "android", all(test, target_os = "linux")))]\n'))
# The tests' own sender of a tunnel is Android's: an abstract socket name, which a Mac has not.
edit("dispatcher.rs",
     ("    #[cfg(unix)]\n    use std::{\n        fs::File,\n        io::{IoSlice, Write},",
      '    #[cfg(target_os = "linux")]\n    use std::{\n        fs::File,\n        io::{IoSlice, Write},'),
     ("    #[cfg(unix)]\n    fn send_uds_fd(", '    #[cfg(target_os = "linux")]\n    fn send_uds_fd('))
edit("direct_relay.rs",
     ("    #[cfg(windows)]\n    crate::tun_win::exclude_host_ip(ip);\n", ""),
     ('    #[cfg(target_os = "linux")]\n    crate::tun_linux::exclude_host_ip(ip);\n', ""),
     ('    #[cfg(not(any(windows, target_os = "linux")))]\n    let _ = ip;\n', "    let _ = ip;\n"))
main = client / "main.rs"
main.write_text(main.read_text(encoding="utf-8") + r'''

fn main() {
    let mut arguments = match rawline_config(rawline_private_file(), std::env::args().skip(1)) {
        Ok(arguments) => arguments,
        Err(error) => {
            eprintln!("[КЛИЕНТ] {error:#}");
            std::process::exit(2);
        }
    };
    if arguments.password.is_empty() {
        arguments.password = std::env::var("CSQTT_PASSWORD").unwrap_or_default();
    }
    let runtime = match tokio::runtime::Builder::new_multi_thread()
        .worker_threads(arguments.workers.div_ceil(8).clamp(2, 4))
        .enable_all()
        .build()
    {
        Ok(runtime) => runtime,
        Err(error) => {
            eprintln!("[КЛИЕНТ] {error}");
            std::process::exit(1);
        }
    };
    let code = runtime.block_on(async {
        let cancel = CancellationToken::new();
        if !arguments.validate_vk_hashes {
            rawline_orders(cancel.clone());
        }
        match run_client(arguments, Some(cancel)).await {
            Ok(()) => 0,
            Err(error) => {
                crate::log_error!("[КЛИЕНТ] {error:#}");
                1
            }
        }
    });
    runtime.shutdown_timeout(Duration::from_secs(1));
    logging::shutdown(Duration::from_secs(1));
    std::process::exit(code);
}

/// The bridge's orders (STOP, PAUSE, CAPTCHA_RESULT|…) come on stdin, and its end is the bridge's: the run ends with it.
fn rawline_orders(cancel: CancellationToken) {
    std::thread::spawn(move || {
        use std::io::BufRead;
        for line in std::io::stdin().lock().lines() {
            let Ok(line) = line else { break };
            let line = line.trim().to_owned();
            if line == "STOP" {
                break;
            }
            // Until the run listens (its calls are still being made) only STOP has a meaning.
            submit_control_line(line);
        }
        cancel.cancel();
    });
}

/// The per-launch private file keeps passwords and tokens out of argv and logs.
fn rawline_private_file() -> Option<Vec<u8>> {
    std::fs::read(std::env::var_os("CSQTT_CONFIG_FILE")?).ok()
}

fn rawline_config(file: Option<Vec<u8>>, mut options: impl Iterator<Item = String>) -> Result<ClientConfig> {
    let mut arguments = ClientConfig {
        // An install's key from the bridge, never the phone's own id.
        device_id: std::env::var("CSQTT_DEVICE_KEY").ok().filter(|key| !key.is_empty()).unwrap_or_else(|| "rawline".to_owned()),
        ..ClientConfig::default()
    };
    if let Some(file) = file {
        let config: serde_json::Value =
            serde_json::from_slice(&file).map_err(|_| anyhow::anyhow!("Invalid private CSQTT configuration"))?;
        let text = |key: &str, field: &mut String| {
            if let Some(value) = config[key].as_str().filter(|value| !value.is_empty()) {
                *field = value.to_owned();
            }
        };
        text("peer", &mut arguments.peer);
        text("listen", &mut arguments.listen);
        text("obfs", &mut arguments.obfs);
        text("captcha_mode", &mut arguments.captcha_mode);
        text("vk_anon_path", &mut arguments.vk_auth_mode);
        text("fingerprint", &mut arguments.fingerprint);
        text("client_ids", &mut arguments.client_ids);
        text("custom_turn_ips", &mut arguments.custom_turn_ips);
        text("srtp_mode", &mut arguments.srtp_mode);
        text("turn_transport", &mut arguments.turn_transport);
        text("salt", &mut arguments.salt);
        text("password", &mut arguments.password);
        text("vk_access_token", &mut arguments.vk_js_token);
        if let Some(hashes) = config["hashes"].as_array() {
            arguments.vk = hashes.iter().filter_map(|hash| hash.as_str()).collect::<Vec<_>>().join(",");
        }
        if let Some(workers) = config["workers"].as_u64() {
            arguments.workers = usize::try_from(workers).unwrap_or(MAX_WORKERS);
        }
        if let Some(generation) = config["generation"].as_u64() {
            arguments.generation = generation;
        }
        if config["hash_source"].as_str() == Some("auto_js") {
            arguments.vk_hash_mode = "auto_js".to_owned();
        }
    }
    // The few options that are not in the file: the check of hashes, and Android's tunnel.
    while let Some(option) = options.next() {
        let (name, mut value) = match option.split_once('=') {
            Some((name, value)) => (name.to_owned(), Some(value.to_owned())),
            None => (option, None),
        };
        let name = name.trim_start_matches('-');
        if name == "validate-vk-hashes" {
            arguments.validate_vk_hashes = true;
            continue;
        }
        let field = match name {
            "vk" => &mut arguments.vk,
            "fingerprint" => &mut arguments.fingerprint,
            "client-ids" => &mut arguments.client_ids,
            "tun-uds" => &mut arguments.tun_uds,
            _ => bail!("unknown option {name}"),
        };
        *field = value.take().or_else(|| options.next()).with_context(|| format!("{name} needs a value"))?;
    }
    Ok(arguments)
}

#[cfg(test)]
mod rawline_config_tests {
    use super::*;

    #[test]
    fn the_private_file_sets_the_whole_run() {
        let file = br#"{"peer":"[2001:db8::1]:46000","listen":"127.0.0.1:5001","password":"secret","vk_access_token":"vk1.private",
            "hash_source":"auto_js","vk_anon_path":"auto_js","workers":100,"generation":42,"salt":"session","turn_transport":"tcp_tls",
            "obfs":"unified","captcha_mode":"rjs","srtp_mode":"dtls","hashes":["first","second"],"client_ids":""}"#;
        let run = rawline_config(Some(file.to_vec()), ["--tun-uds".to_owned(), "/private/fd".to_owned()].into_iter()).unwrap();
        assert_eq!((run.peer.as_str(), run.listen.as_str(), run.password.as_str()), ("[2001:db8::1]:46000", "127.0.0.1:5001", "secret"));
        assert_eq!((run.vk_js_token.as_str(), run.vk_hash_mode.as_str(), run.vk_auth_mode.as_str()), ("vk1.private", "auto_js", "auto_js"));
        assert_eq!((run.workers, run.generation, run.salt.as_str()), (100, 42, "session"));
        assert_eq!((run.turn_transport.as_str(), run.obfs.as_str(), run.srtp_mode.as_str()), ("tcp_tls", "unified", "dtls"));
        assert_eq!((run.captcha_mode.as_str(), run.vk.as_str(), run.tun_uds.as_str()), ("rjs", "first,second", "/private/fd"));
        assert!(SrtpMode::parse(&run.srtp_mode).is_ok() && ObfsMode::parse(&run.obfs).is_ok());
    }

    #[test]
    fn a_check_of_hashes_needs_no_file() {
        let options = ["--validate-vk-hashes", "--vk", "a,b", "--fingerprint=firefox", "--client-ids", "1"];
        let run = rawline_config(None, options.into_iter().map(str::to_owned)).unwrap();
        assert!(run.validate_vk_hashes);
        assert_eq!((run.vk.as_str(), run.fingerprint.as_str(), run.client_ids.as_str()), ("a,b", "firefox", "1"));
        assert!(rawline_config(None, ["--vk".to_owned()].into_iter()).is_err());
        assert!(rawline_config(Some(b"{".to_vec()), std::iter::empty()).is_err());
    }
}
''', encoding="utf-8", newline="\n")

# VK Teams and the other TURN sources: TURN from the bridge when it serves one (csqtt_turn_account.py).
sys.path.insert(0, str(Path(__file__).resolve().parent))
import csqtt_turn_account  # noqa: E402
csqtt_turn_account.apply(root)
