use std::io;
use std::io::BufWriter;
use std::time::{Duration, Instant};
use crossterm::event;
use crossterm::event::{Event, KeyCode, KeyEventKind, KeyModifiers};
use crate::models::Connection;
use crate::snapshot::collect_connections;
use crate::terminal::TerminalGuard;
use crate::ui;

pub struct AppState{
    pub connections: Vec<Connection>,
    pub scroll_offset: usize,
    pub term_size: (u16, u16),
    pub running: bool,
    pub last_refresh: Instant,
    pub refresh_interval: Duration,
}
impl AppState{
    fn max_scroll(&self) -> usize {
        self.connections.len().saturating_sub(self.body_height())
    }

    fn clamp_scroll(&mut self) {
        self.scroll_offset = self.scroll_offset.min(self.max_scroll());
    }

    pub fn body_height(&self) -> usize{
        self.term_size.1.saturating_sub(2) as usize
    }
    pub fn new() -> io::Result<Self>{
        Ok(Self{
            connections: collect_connections(),
            scroll_offset: 0,
            term_size: crossterm::terminal::size()?,
            running: true,
            last_refresh: Instant::now(),
            refresh_interval: Duration::from_secs(1),
        })
    }

    fn time_until_refresh(&self) -> Duration{
        self.refresh_interval.saturating_sub(self.last_refresh.elapsed())
    }

    fn handle_key(&mut self, key: event::KeyEvent){
        match key.code{
            KeyCode::Char('q') => self.running = false,
            KeyCode::Up => {
                if self.scroll_offset > 0{
                    self.scroll_offset -= 1;
                }
            },
            KeyCode::Down => {
                if self.scroll_offset < self.max_scroll() {
                    self.scroll_offset += 1;
                }
            },
            KeyCode::Char('c') if key.modifiers.contains(KeyModifiers::CONTROL) => self.running = false,
            _ => {}
        }
    }

    fn handle_resize(&mut self, width: u16, height: u16){
        self.term_size = (width, height);
        self.clamp_scroll();
    }

    fn refresh_due(&self) -> bool{
        self.last_refresh.elapsed() >= self.refresh_interval
    }

    fn refresh(&mut self){
        self.connections = collect_connections();
        self.last_refresh = Instant::now();
        self.clamp_scroll();
    }
}

pub fn run() -> io::Result<()>{
    let _guard = TerminalGuard::new()?;
    let mut out = BufWriter::new(io::stdout());
    let mut state = AppState::new()?;

    while state.running{
        ui::draw(&mut out, &state)?;

        let timeout = state.time_until_refresh();
        if event::poll(timeout)?{
            match event::read()?{
                Event::Key(k) if k.kind == KeyEventKind::Press => state.handle_key(k),
                Event::Resize(w, h) => state.handle_resize(w, h),
                _ => {}
            }
        }
        if state.refresh_due(){
            state.refresh();
        }
    }


    Ok(())
}

