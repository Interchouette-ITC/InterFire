#![forbid(unsafe_code)]

fn main() -> std::io::Result<()> {
    interfirectl::run(std::env::args().skip(1))
}
