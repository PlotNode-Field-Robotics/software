use std::process::ExitCode;

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let code = privacy_gate::cli::run(
        &args,
        &mut std::io::stdin(),
        &mut std::io::stdout(),
        &mut std::io::stderr(),
    );
    // Returned, not `process::exit`: no early exit in the tree (escape-hatch rule).
    ExitCode::from(u8::try_from(code).unwrap_or(1))
}
