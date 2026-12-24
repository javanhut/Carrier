//! Embedded terminal pane for `carrier run -it`: the container's PTY output is
//! fed through a vt100 emulator and drawn inside a ratatui frame with a status
//! border. Keystrokes are encoded back to the guest PTY over the same vsock
//! channel. Ctrl-Q ends the session (the run is ephemeral — the VM dies with
//! this process).

use std::io::{BufReader, Write};
use std::os::unix::net::UnixStream;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use ratatui::crossterm::event::{Event, KeyCode, KeyEvent, KeyEventKind, KeyModifiers, poll, read};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::Span;
use ratatui::widgets::{Block, BorderType};
use tui_term::widget::PseudoTerminal;

use super::vm;

/// What the container has sent besides terminal output.
#[derive(Default)]
struct Outcome {
    /// runc's message if the container could not start.
    error: Vec<u8>,
    exit: Option<Result<i32, String>>,
}

/// Size of the pane's interior in a `cols` x `rows` terminal: minus the border.
pub fn pane_size((cols, rows): (u16, u16)) -> (u16, u16) {
    (
        cols.saturating_sub(2).max(10),
        rows.saturating_sub(2).max(3),
    )
}

/// Show the session until the container exits, and return its exit code.
pub fn session(stream: UnixStream, title: &str) -> Result<i32, String> {
    let parser = Arc::new(Mutex::new(vt100::Parser::new(24, 80, 0)));
    let outcome = Arc::new(Mutex::new(Outcome::default()));
    let result = run(stream, title, &parser, &outcome);
    ratatui::restore();

    // The pane disappears with the alternate screen; leave its last contents
    // behind, or a short command's output would never be seen.
    let parser = parser.lock().unwrap();
    let last = parser.screen().contents();
    if !parser.screen().alternate_screen() && !last.trim().is_empty() {
        println!("{}", last.trim_end());
    }
    result.map_err(|e| format!("terminal session: {e}"))?;
    let mut outcome = outcome.lock().unwrap();
    eprint!("{}", String::from_utf8_lossy(&outcome.error));
    outcome.exit.take().unwrap_or(Ok(0)) // None: ended with Ctrl-Q
}

fn run(
    mut stream: UnixStream,
    title: &str,
    parser: &Arc<Mutex<vt100::Parser>>,
    outcome: &Arc<Mutex<Outcome>>,
) -> std::io::Result<()> {
    let mut term = ratatui::init();
    let size = term.size()?;
    let (cols, rows) = pane_size((size.width, size.height));
    parser.lock().unwrap().screen_mut().set_size(rows, cols);
    // The terminal may have been resized while the VM booted.
    stream.write_all(&resize_message(cols, rows))?;

    let dirty = Arc::new(AtomicBool::new(true));
    let done = Arc::new(AtomicBool::new(false));

    // Guest -> emulator, in a thread (read blocks), until the container exits.
    let mut reader = BufReader::new(stream.try_clone()?);
    {
        let (parser, outcome) = (parser.clone(), outcome.clone());
        let (dirty, done) = (dirty.clone(), done.clone());
        std::thread::spawn(move || {
            let exit = loop {
                match vm::read_exec_message(&mut reader) {
                    Ok((vm::EXEC_STDOUT, output)) => {
                        parser.lock().unwrap().process(&output);
                        dirty.store(true, Ordering::Relaxed);
                    }
                    Ok((vm::EXEC_STDERR, message)) => {
                        outcome.lock().unwrap().error.extend(message);
                    }
                    Ok((vm::EXEC_EXIT, code)) => break vm::exit_code(&code),
                    Ok(_) => {}
                    Err(e) => break Err(e),
                }
            };
            outcome.lock().unwrap().exit = Some(exit);
            done.store(true, Ordering::Release);
        });
    }

    let title = format!(" ⬢ {title} ");
    while !done.load(Ordering::Acquire) {
        if poll(Duration::from_millis(16))? {
            match read()? {
                Event::Key(key) if key.kind != KeyEventKind::Release => {
                    if key.code == KeyCode::Char('q')
                        && key.modifiers.contains(KeyModifiers::CONTROL)
                    {
                        break;
                    }
                    if let Some(bytes) = encode_key(&key) {
                        stream.write_all(&vm::exec_message(vm::EXEC_STDIN, &bytes))?;
                    }
                }
                Event::Resize(w, h) => {
                    let (cols, rows) = pane_size((w, h));
                    parser.lock().unwrap().screen_mut().set_size(rows, cols);
                    stream.write_all(&resize_message(cols, rows))?;
                    dirty.store(true, Ordering::Relaxed);
                }
                Event::Paste(text) if !text.is_empty() => {
                    stream.write_all(&vm::exec_message(vm::EXEC_STDIN, text.as_bytes()))?
                }
                _ => {}
            }
            dirty.store(true, Ordering::Relaxed);
        }
        if dirty.swap(false, Ordering::Relaxed) {
            let parser = parser.lock().unwrap();
            let screen = parser.screen();
            term.draw(|f| {
                let block = Block::bordered()
                    .border_type(BorderType::Rounded)
                    .border_style(Style::new().fg(Color::DarkGray))
                    .title(Span::styled(
                        title.clone(),
                        Style::new().fg(Color::Cyan).add_modifier(Modifier::BOLD),
                    ))
                    .title_bottom(
                        Span::styled(" Ctrl-Q quit ", Style::new().fg(Color::DarkGray))
                            .into_right_aligned_line(),
                    );
                f.render_widget(PseudoTerminal::new(screen).block(block), f.area());
            })?;
        }
    }
    Ok(())
}

fn resize_message(cols: u16, rows: u16) -> Vec<u8> {
    let size = [cols.to_be_bytes(), rows.to_be_bytes()].concat();
    vm::exec_message(vm::EXEC_RESIZE, &size)
}

/// Terminal input encoding for the guest PTY: the common keys a shell, editor,
/// or pager needs. Unhandled keys are dropped.
fn encode_key(key: &KeyEvent) -> Option<Vec<u8>> {
    let mut bytes = if key.modifiers.contains(KeyModifiers::ALT) {
        vec![0x1b]
    } else {
        Vec::new()
    };
    match key.code {
        KeyCode::Char(c) if key.modifiers.contains(KeyModifiers::CONTROL) => {
            bytes.push((c.to_ascii_lowercase() as u8) & 0x1f)
        }
        KeyCode::Char(c) => bytes.extend(c.to_string().into_bytes()),
        KeyCode::Enter => bytes.push(b'\r'),
        KeyCode::Tab => bytes.push(b'\t'),
        KeyCode::BackTab => bytes.extend(b"\x1b[Z"),
        KeyCode::Backspace => bytes.push(0x7f),
        KeyCode::Esc => bytes.push(0x1b),
        KeyCode::Up => bytes.extend(b"\x1b[A"),
        KeyCode::Down => bytes.extend(b"\x1b[B"),
        KeyCode::Right => bytes.extend(b"\x1b[C"),
        KeyCode::Left => bytes.extend(b"\x1b[D"),
        KeyCode::Home => bytes.extend(b"\x1b[H"),
        KeyCode::End => bytes.extend(b"\x1b[F"),
        KeyCode::PageUp => bytes.extend(b"\x1b[5~"),
        KeyCode::PageDown => bytes.extend(b"\x1b[6~"),
        KeyCode::Delete => bytes.extend(b"\x1b[3~"),
        KeyCode::Insert => bytes.extend(b"\x1b[2~"),
        _ => return None,
    }
    Some(bytes)
}
