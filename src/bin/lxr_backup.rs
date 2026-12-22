use std::collections::BTreeSet;
use std::path::Path;
use std::process::exit;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use elykseer_lib::common::configuration::{Configuration, default_db_path};
use elykseer_lib::common::fsutils::{PRIVATE_FILE_MODE, create_dir_all_mode, dir_mode_for};
use elykseer_lib::common::keyring::unlock;
use elykseer_lib::common::metacrypt::{Keys, MetaDb};
use elykseer_lib::common::metadata::{
    output_rel_files_json, output_rel_keys_json, read_key_json, read_relfile_json,
};
use elykseer_lib::common::reldirs::{self, Scan, norm_dir};
use elykseer_lib::common::tracer::{LogFn, LogLevel, Tracer};
use elykseer_lib::common::utilities::file_hash;
use elykseer_lib::nchunks::Nchunks;
use elykseer_lib::processor::Processor;

// Exit codes: 0 all files backed up, 1 a file or its metadata failed,
// 2 usage error.

// ---------------------------------------------------------------------------
// Argument parsing
// ---------------------------------------------------------------------------

struct Args {
    verbose: bool,
    dryrun: bool,
    chunk_path: String,
    db_path: String,
    nchunks: Nchunks,
    my_id: Option<String>,
    signer: String,
    repair: bool,
    chunk_mode: u32,
    recursive: bool,
    directory: String,
    files: Vec<String>,
}

fn print_usage() {
    eprintln!("lxr_backup -i <id> [options] [-D <dir> [-R]] [<file> ...]");
    eprintln!("  -i <id>       own identifier (required)");
    eprintln!("  -x <path>     output path for encrypted chunks (default: lxr)");
    eprintln!(
        "  -d <path>     database path (default: $XDG_DATA_HOME/elykseer or ~/.local/share/elykseer)"
    );
    eprintln!("  -n <int>      number of chunks 16-256 per assembly (default: 16)");
    eprintln!("  -m <octal>    permissions of chunk files (default: 600)");
    eprintln!("  -D <dir>      directory to backup");
    eprintln!("  -R            recursively backup directory");
    eprintln!("  -y            dry run: print the metadata instead of writing it");
    eprintln!("  --signer <fpr> fingerprint of the key that signed the keyring of the metadata");
    eprintln!("                (or environment variable LXR_SIGNER)");
    eprintln!("  --repair      replace directory listings that cannot be read (each is named);");
    eprintln!("                without it they stop the backup from writing file metadata");
    eprintln!("  -v            verbose output");
    eprintln!("  -h, --help    show this help");
    eprintln!("  --version     show the version");
}

fn usage_error(msg: &str) -> ! {
    eprintln!("{}", msg);
    print_usage();
    exit(2)
}

impl Args {
    fn parse() -> Self {
        let mut args = Args {
            verbose: false,
            dryrun: false,
            chunk_path: "lxr".to_string(),
            db_path: default_db_path().unwrap_or_default(),
            nchunks: Nchunks::new(Nchunks::MIN),
            my_id: None,
            signer: String::new(),
            repair: false,
            chunk_mode: PRIVATE_FILE_MODE,
            recursive: false,
            directory: String::new(),
            files: Vec::new(),
        };
        let mut iter = std::env::args().skip(1);
        while let Some(arg) = iter.next() {
            let mut value = || {
                iter.next()
                    .unwrap_or_else(|| usage_error(&format!("option {} needs a value", arg)))
            };
            match arg.as_str() {
                "-v" => args.verbose = true,
                "-y" => args.dryrun = true,
                "-R" => args.recursive = true,
                "-x" => args.chunk_path = value(),
                "-d" => args.db_path = value(),
                "-i" => args.my_id = Some(value()),
                "--signer" => args.signer = value(),
                "--repair" => args.repair = true,
                "-D" => args.directory = value(),
                "-n" => {
                    let v = value();
                    args.nchunks = v
                        .parse::<i32>()
                        .ok()
                        .and_then(|n| Nchunks::try_from(n).ok())
                        .unwrap_or_else(|| {
                            usage_error(&format!(
                                "-n must be between {} and {}, got {}",
                                Nchunks::MIN,
                                Nchunks::MAX,
                                v
                            ))
                        });
                }
                "-m" => match u32::from_str_radix(&value(), 8) {
                    Ok(m) if m <= 0o777 => args.chunk_mode = m,
                    _ => usage_error("-m expects an octal mode, e.g. 600 or 644"),
                },
                "-h" | "--help" => {
                    print_usage();
                    exit(0);
                }
                "--version" => {
                    println!("lxr_backup {}", env!("CARGO_PKG_VERSION"));
                    exit(0);
                }
                other if other.starts_with('-') => {
                    usage_error(&format!("unknown option: {}", other))
                }
                other => args.files.push(other.to_string()),
            }
        }
        args
    }
}

// ---------------------------------------------------------------------------
// Failure accounting
// ---------------------------------------------------------------------------

type Failures = Arc<AtomicUsize>;

fn fail(failures: &Failures, msg: &str) {
    failures.fetch_add(1, Ordering::Relaxed);
    eprintln!("{}", msg);
}

/// A tracer that prints like the stdout tracers and counts warnings and
/// errors: each of them means that something was not backed up.
fn counting_tracer(verbose: bool, failures: &Failures) -> Tracer {
    let plain = |level: LogLevel| -> LogFn {
        if verbose {
            Box::new(move |m| Tracer::output_stdout(level, m))
        } else {
            Box::new(|_| Some(()))
        }
    };
    let counted = |level: LogLevel| -> LogFn {
        let failures = Arc::clone(failures);
        Box::new(move |m| {
            failures.fetch_add(1, Ordering::Relaxed);
            Tracer::output_stdout(level, m)
        })
    };
    Tracer::new(
        plain(LogLevel::Debug),
        plain(LogLevel::Info),
        counted(LogLevel::Warning),
        counted(LogLevel::Error),
    )
}

// ---------------------------------------------------------------------------
// Backup helpers
// ---------------------------------------------------------------------------

/// Blocks of earlier files may be lost with the assembly: write no meta data.
fn abort(at: &str) -> ! {
    eprintln!("backup aborted {at}: an assembly could not be written; no meta data saved");
    exit(1);
}

/// A file that cannot be read is reported and skipped.
fn readable_file(fp: &Path) -> Result<(), String> {
    let meta = std::fs::metadata(fp).map_err(|e| e.to_string())?;
    if !meta.is_file() {
        return Err("not a regular file".to_string());
    }
    std::fs::File::open(fp)
        .map(|_| ())
        .map_err(|e| e.to_string())
}

/// What one run needs besides the processor.
struct Run {
    meta: MetaDb,
    scan: Scan,
    failures: Failures,
    recursive: bool,
}

/// A record that cannot be read is not "not found": it would be replaced.
fn unreadable(why: &str) -> ! {
    eprintln!("error: meta data cannot be read: {}", why);
    exit(1);
}

fn run_file_backup(proc: Processor, run: &mut Run, filepath: &Path) -> Processor {
    let name = filepath.to_string_lossy().into_owned();
    if let Err(msg) = readable_file(filepath) {
        run.scan.saw_failure(&name);
        fail(
            &run.failures,
            &format!("cannot backup file '{}': {}", filepath.display(), msg),
        );
        return proc;
    }
    // deduplication against the metadata of an earlier backup of this file
    let fhash = file_hash(&name, &proc.config.my_id);
    let rel = read_relfile_json(&run.meta, &fhash).unwrap_or_else(|e| unreadable(&e));
    let known = |fh: &str| rel.as_ref().filter(|_| fh == fhash);
    let before = run.failures.load(Ordering::Relaxed);
    let proc = proc
        .file_backup(
            |fh| known(fh).map(|(fi, _)| fi.fchecksum.clone()),
            |fh| known(fh).map(|(_, bs)| bs.clone()).unwrap_or_default(),
            filepath,
        )
        .unwrap_or_else(|| abort(&format!("at file '{}'", filepath.display())));
    // the content that is now in the meta data: that of this run, or the
    // previous one if the file is unchanged; a failure means not backed up
    let current = proc
        .cache
        .acfistore
        .find(&name)
        .or(rel.as_ref().map(|(fi, _)| fi));
    match current {
        Some(fi) if run.failures.load(Ordering::Relaxed) == before => {
            run.scan.saw_file(&name, fi.fsize, &fi.fchecksum, &fhash)
        }
        _ => run.scan.saw_failure(&name),
    }
    proc
}

fn run_dir_backup(proc: Processor, run: &mut Run, dirpath: &Path) -> Processor {
    let (files, _dirs) = Processor::list_directory_entries(dirpath);
    let proc = files
        .0
        .iter()
        .fold(proc, |p, fp| run_file_backup(p, run, fp));
    if let Err(msg) = run.scan.saw_dir(&dirpath.to_string_lossy(), run.recursive) {
        eprintln!("warning: {}", msg);
    }
    proc
}

fn recursive_dir_backup(proc: Processor, run: &mut Run, dirpath: &Path) -> Processor {
    println!("recurse into {}", dirpath.display());
    let proc = run_dir_backup(proc, run, dirpath);
    let (_files, dirs) = Processor::list_directory_entries(dirpath);
    dirs.0
        .iter()
        .fold(proc, |p, dp| recursive_dir_backup(p, run, dp))
}

/// Every block must refer to an assembly whose key is known, either from
/// this run or from the metadata of an earlier backup (deduplication).
fn check_keys(proc: &Processor, meta: &MetaDb, failures: &Failures) {
    let aids: BTreeSet<&str> = proc
        .cache
        .acfbstore
        .entries
        .iter()
        .map(|(_, bi)| bi.blockaid.as_str())
        .collect();
    for aid in aids {
        if proc.cache.ackstore.find(aid).is_none()
            && !matches!(read_key_json(meta, aid), Ok(Some(_)))
        {
            fail(
                failures,
                &format!("no key for assembly {}; its blocks cannot be restored", aid),
            );
        }
    }
}

// ---------------------------------------------------------------------------
// main
// ---------------------------------------------------------------------------

fn main() {
    let args = Args::parse();

    if args.files.is_empty() && args.directory.is_empty() {
        println!("no directory or no files to backup given in command line arguments.");
        print_usage();
        return;
    }
    let Some(my_id) = args.my_id.clone() else {
        usage_error("own identifier missing: -i <id> is required.");
    };
    if args.db_path.is_empty() {
        usage_error("no default database path ($HOME not set): -d <path> is required.");
    }

    let db_path = Path::new(&args.db_path);
    // a dry run without database has no keyring: it needs none to print
    let keys = if args.dryrun && !db_path.exists() {
        Keys::ephemeral()
    } else {
        unlock(&args.signer, db_path, &my_id)
    }
    .unwrap_or_else(|e| {
        eprintln!("error: {}", e);
        exit(1);
    });

    let failures: Failures = Arc::new(AtomicUsize::new(0));

    let config = Arc::new(
        Configuration::new(
            args.nchunks.to_positive(),
            args.chunk_path.clone(),
            args.db_path.clone(),
            my_id.clone(),
            counting_tracer(args.verbose, &failures),
        )
        .with_chunk_mode(args.chunk_mode),
    );

    // ensure the chunk directory exists
    if let Err(e) = create_dir_all_mode(Path::new(&args.chunk_path), dir_mode_for(args.chunk_mode))
    {
        eprintln!("cannot create directory '{}': {}", args.chunk_path, e);
        exit(1);
    }
    let mut run = Run {
        meta: MetaDb::new(db_path, &my_id, keys),
        scan: Scan::default(),
        failures: Arc::clone(&failures),
        recursive: args.recursive,
    };

    let proc = Processor::prepare(Arc::clone(&config));

    let proc = if args.directory.is_empty() {
        // backup each file
        args.files.iter().fold(proc, |p, filename| {
            if norm_dir(filename).is_none() {
                eprintln!(
                    "warning: file name '{}' contains '..': it is backed up but not listed",
                    filename
                );
            }
            run_file_backup(p, &mut run, Path::new(filename))
        })
    } else if args.recursive {
        recursive_dir_backup(proc, &mut run, Path::new(&args.directory))
    } else {
        run_dir_backup(proc, &mut run, Path::new(&args.directory))
    };

    // close the processor — finalise and extract chunks
    let proc = proc.close().unwrap_or_else(|| abort("while closing"));

    // output relations: keys first, a relfile is useless without them
    let Run { meta, scan, .. } = run;
    if args.dryrun {
        if let Err(e) = output_rel_files_json(&proc, &meta, true) {
            fail(&failures, &e);
        }
    } else {
        if let Err(e) = output_rel_keys_json(&proc, &meta) {
            fail(&failures, &e);
        }
        // an unreadable listing stops the file meta data too
        match reldirs::changes(scan, &meta, args.repair) {
            Err(e) => fail(&failures, &e),
            Ok(changes) => {
                for msg in &changes.repaired {
                    eprintln!("repaired: {}", msg);
                }
                if let Err(e) = output_rel_files_json(&proc, &meta, false) {
                    fail(&failures, &e);
                }
                if let Err(e) = reldirs::apply(&meta, &changes) {
                    fail(&failures, &e);
                }
            }
        }
        check_keys(&proc, &meta, &failures);
    }

    let nfailed = failures.load(Ordering::Relaxed);
    if nfailed > 0 {
        eprintln!(
            "backup incomplete: {} failure{}, see messages above",
            nfailed,
            if nfailed > 1 { "s" } else { "" }
        );
        exit(1);
    }
    println!("done.");
}
