// MIT License © 2025 Motohiro Suzuki

use clap::Parser;

#[derive(Parser, Debug)]
#[command(author, version, about)]
pub struct Args {
    /// path to stage161_vectors.json
    #[arg(long, default_value = "")]
    pub vectors: String,

    /// case index if vectors is list/wrapper
    #[arg(long, default_value_t = 0)]
    pub case_index: usize,

    /// read JSON from stdin instead of --vectors
    #[arg(long, default_value_t = false)]
    pub stdin: bool,
}

impl Args {
    pub fn parse() -> Self {
        <Self as Parser>::parse()
    }
}
