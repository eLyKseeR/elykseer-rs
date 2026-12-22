//! The keys that encrypt the meta data of an identity, see `common::keyring`.

use std::path::Path;
use std::process::exit;

use elykseer_lib::common::configuration::default_db_path;
use elykseer_lib::common::keyring;

// Exit codes: 0 done, 1 failed, 2 usage error.

fn print_usage() {
    eprintln!("lxr_keyring init|show|recipients -i <id> --signer <fpr> [options]");
    eprintln!("  init          make new keys for the identity");
    eprintln!("  show          show the key id, the signer and the readers");
    eprintln!("  recipients    encrypt the keys to another list of recipients");
    eprintln!("  -i <id>       own identifier (required)");
    eprintln!(
        "  -d <path>     database path (default: $XDG_DATA_HOME/elykseer or ~/.local/share/elykseer)"
    );
    eprintln!("  --signer <fpr>     full fingerprint of the key that signs the keyring: the only");
    eprintln!("                     one that is trusted (or environment variable LXR_SIGNER)");
    eprintln!("  --recipient <fpr>  full fingerprint of a key that can read the keyring (init,");
    eprintln!("                     recipients: at least two, one for recovery)");
    eprintln!("  -h, --help    show this help");
    eprintln!("  --version     show the version");
}

fn usage_error(msg: &str) -> ! {
    eprintln!("{}", msg);
    print_usage();
    exit(2)
}

fn main() {
    let mut db_path = default_db_path().unwrap_or_default();
    let mut my_id = String::new();
    let mut signer = String::new();
    let mut recipients = Vec::new();
    let mut commands = Vec::new();
    let mut iter = std::env::args().skip(1);
    while let Some(arg) = iter.next() {
        let mut value = || {
            iter.next()
                .unwrap_or_else(|| usage_error(&format!("option {} needs a value", arg)))
        };
        match arg.as_str() {
            "-d" => db_path = value(),
            "-i" => my_id = value(),
            "--signer" => signer = value(),
            "--recipient" => recipients.push(value()),
            "-h" | "--help" => {
                print_usage();
                exit(0);
            }
            "--version" => {
                println!("lxr_keyring {}", env!("CARGO_PKG_VERSION"));
                exit(0);
            }
            other if other.starts_with('-') => usage_error(&format!("unknown option: {}", other)),
            other => commands.push(other.to_string()),
        }
    }
    let signer = keyring::signer_or_env(&signer);
    let command = match commands.as_slice() {
        [c] if ["init", "show", "recipients"].contains(&c.as_str()) => c.as_str(),
        _ => usage_error("one command is needed: init, show or recipients"),
    };
    if my_id.is_empty() {
        usage_error("own identifier missing: -i <id> is required.");
    }
    if db_path.is_empty() {
        usage_error("no default database path ($HOME not set): -d <path> is required.");
    }
    if signer.is_empty() {
        usage_error("the signer is missing: use --signer or set LXR_SIGNER.");
    }

    let db = Path::new(&db_path);
    let result = match command {
        "init" => keyring::init(db, &my_id, &signer, &recipients)
            .map(|keys| println!("keyring made, key id {}", keys.kid)),
        "show" => keyring::load(db, &my_id, &signer).map(|(keys, readers)| {
            println!("key id   {}", keys.kid);
            println!("signer   {}", signer.to_uppercase());
            for reader in readers {
                println!("reader   {}", reader);
            }
        }),
        _ => keyring::set_recipients(db, &my_id, &signer, &recipients)
            .map(|()| println!("recipients changed")),
    };
    if let Err(e) = result {
        eprintln!("lxr_keyring: {}", e);
        exit(1);
    }
}
