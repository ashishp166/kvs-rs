use clap::{Parser, Subcommand, ValueEnum};
use kvs::{Durability, KvStore, KvsError};

#[derive(Parser, Debug)]
#[command(version, about = "Log key value store")]
struct Cli {
    // Durability policy: when to fsync to disk
    #[arg(long, value_enum, default_value_t = DurabilityFlag::Relaxed)]
    durability: DurabilityFlag,

    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand, Debug)]
enum Command {
    /// Get value of a key
    Get { key: String },
    /// Set the value of a key
    Set { key: String, value: String },
    /// Remove a key
    Rm { key: String },
}

#[derive(Copy, Clone, Debug, ValueEnum)]
enum DurabilityFlag {
    Relaxed,
    Always,
    Never,
}
impl From<DurabilityFlag> for Durability {
    fn from(f: DurabilityFlag) -> Durability {
        match f {
            DurabilityFlag::Relaxed => Durability::RelaxedEvery(100),
            DurabilityFlag::Always  => Durability::Always,
            DurabilityFlag::Never   => Durability::Never,
        }
    }
}

fn main() {
    let cli = Cli::parse();

    let mut store = match KvStore::open_with_durability("./data", cli.durability.into()) {
        Ok(store) => store,
        Err(e) => {
            eprintln!("Failed to open store: {}", e);
            std::process::exit(1);
        }
    };

    match cli.command {
        Command::Get { key } => match store.get(key) {
            Ok(Some(v)) => { println!("{v}"); std::process::exit(0); }
            Ok(None)    => { println!("Key not found"); std::process::exit(0); }
            Err(e)      => { eprintln!("{}", e); std::process::exit(1); }
        },

        Command::Set { key, value } => {
            if let Err(e) = store.set(key, value) {
                eprintln!("{}", e);
                std::process::exit(1);
            }
            std::process::exit(0);
        }

        Command::Rm { key } => match store.remove(key) {
            Ok(()) => std::process::exit(0),
            Err(KvsError::KeyNotFound) => {
                println!("Key not found");
                std::process::exit(1);
            }
            Err(e) => {
                eprintln!("{}", e);
                std::process::exit(1);
            }
        },
    }
}
