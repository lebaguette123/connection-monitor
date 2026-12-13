use std::io;
use std::io::Write;
use crossterm::cursor::MoveTo;
use crossterm::queue;
use crossterm::style::Print;
use crossterm::terminal::{Clear, ClearType};
use crate::app::AppState;
use crate::models::Connection;
use crate::processes::display_or_dash;

struct Columns {
    local: usize,
    remote: usize,
    process: usize,
}

const W_PROTO: usize = 5;
const W_STATE: usize = 13;
const GAPS: usize = 4;

impl Columns {
    fn for_width(width: u16) -> Self {
        let remaining = (width as usize).saturating_sub(W_PROTO + W_STATE + GAPS);
        let endpoint = (remaining.saturating_sub(20) / 2).clamp(15, 47);
        let process = remaining.saturating_sub(endpoint * 2);
        Self { local: endpoint, remote: endpoint, process }
    }
}

pub fn draw(out: &mut impl Write, state: &AppState) -> io::Result<()> {
    let cols = Columns::for_width(state.term_size.0);
    let header = layout_line(&cols, "PROTO", "LOCAL ADDRESS", "REMOTE ADDRESS", "STATE", "PROCESS");

    queue!(out, MoveTo(0, 0), Print(header), Clear(ClearType::UntilNewLine))?;

    let body_height = state.body_height();
    let start = state.scroll_offset.min(state.connections.len());
    let end = (start + body_height).min(state.connections.len());
    let visible = &state.connections[start..end];

    for (i, c) in visible.iter().enumerate() {
        queue!(out, MoveTo(0, 1 + i as u16), Print(format_row(c, &cols)), Clear(ClearType::UntilNewLine))?;
    }

    queue!(out, MoveTo(0, 1 + visible.len() as u16), Clear(ClearType::FromCursorDown))?;
    out.flush()?;
    Ok(())
}

fn format_row(c: &Connection, cols: &Columns) -> String {
    layout_line(
        cols,
        &c.protocol.to_string(),
        &c.local_endpoint.to_string(),
        &c.remote_endpoint.map_or("*:*".to_string(), |r| r.to_string()),
        &display_or_dash(c.state.as_ref()),
        &c.process.to_string(),
    )
}
fn layout_line(cols: &Columns, proto: &str, local: &str, remote: &str, state: &str, process: &str) -> String {
    let (l, r, p) = (cols.local, cols.remote, cols.process);
    format!(
        "{proto:<W_PROTO$} {local:<l$.l$} {remote:<r$.r$} {state:<W_STATE$} {process:.p$}"
    )
}