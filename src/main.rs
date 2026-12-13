extern crate core;

use std::io;
use crossterm::cursor::Show;
use crossterm::execute;
use crossterm::terminal::{disable_raw_mode, LeaveAlternateScreen};

mod models;
mod processes;
mod snapshot;
pub mod tables;
mod terminal;
mod ui;
mod app;

fn main() -> io::Result<()> {
    let default_hook = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        let _ = execute!(io::stdout(), Show, LeaveAlternateScreen);
        let _ = disable_raw_mode();
        default_hook(info);
    }));

    app::run()
}
