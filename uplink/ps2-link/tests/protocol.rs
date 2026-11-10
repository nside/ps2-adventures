//! Protocol behaviour against the in-memory mock monitor.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use ps2_link::mock::{Machine, MockTransport};
use ps2_link::proto::{CMD_KEYS, CMD_OUT, CMD_POKE};
use ps2_link::{Client, Error, Options, Regs};

fn fast() -> Options {
    Options {
        ready_timeout: Duration::from_millis(3),
        reply_timeout: Duration::from_millis(3),
        dos_grace: Duration::ZERO,
        attempts: 4,
        retry_pause: Duration::ZERO,
        max_poke: 508,
        baud: 115_200,
    }
}

fn session() -> (Client, Arc<Mutex<Machine>>) {
    let t = MockTransport::new();
    let machine = t.machine.clone();
    (Client::connect(Box::new(t), fast()).expect("connect"), machine)
}

#[test]
fn connect_reads_the_info_block() {
    let (c, _) = session();
    assert_eq!(c.info.version, (1, 0));
    assert!(c.info.resident);
    assert_eq!(c.info.dos_version, (3, 30));
    assert_eq!(c.info.baud(), 115_200);
}

#[test]
fn memory_round_trips_across_chunk_boundaries() {
    let (mut c, m) = session();
    let data: Vec<u8> = (0..5000u32).map(|i| (i * 7 + 3) as u8).collect();
    c.poke(0x2000, 0x0010, &data).unwrap();
    assert_eq!(c.peek(0x2000, 0x0010, data.len()).unwrap(), data);
    // 5000 bytes need ten POKE frames of at most 508 data bytes.
    assert_eq!(m.lock().unwrap().executed[&CMD_POKE], 10);
}

#[test]
fn offsets_wrap_inside_the_segment() {
    let (mut c, m) = session();
    m.lock().unwrap().load(0x3000, 0xFFFE, &[1, 2]);
    m.lock().unwrap().load(0x3000, 0x0000, &[3, 4]);
    assert_eq!(c.peek(0x3000, 0xFFFE, 4).unwrap(), vec![1, 2, 3, 4]);
}

#[test]
fn linear_reads_cross_segments() {
    let (mut c, m) = session();
    m.lock().unwrap().load(0xA000, 0xFFFF, &[0xAA]);
    m.lock().unwrap().load(0xB000, 0x0000, &[0xBB]);
    assert_eq!(c.peek_linear(0xAFFFF, 2).unwrap(), vec![0xAA, 0xBB]);
}

#[test]
fn a_missing_ready_byte_is_retried() {
    let (mut c, m) = session();
    m.lock().unwrap().faults.ignore_attention = 2;
    assert_eq!(c.peek(0x40, 0x1A, 2).unwrap(), vec![0x1E, 0x00]);
    assert_eq!(c.stats.retries, 2);
}

#[test]
fn a_damaged_request_is_resent() {
    let (mut c, m) = session();
    m.lock().unwrap().faults.corrupt_requests = 1;
    c.poke(0x2000, 0, &[9, 8, 7]).unwrap();
    assert_eq!(c.peek(0x2000, 0, 3).unwrap(), vec![9, 8, 7]);
    assert_eq!(c.stats.retries, 1);
}

#[test]
fn a_lost_reply_does_not_repeat_a_port_write() {
    let (mut c, m) = session();
    m.lock().unwrap().faults.drop_replies = 1;
    c.port_out(0x3C8, &[0x10]).unwrap();
    let m = m.lock().unwrap();
    assert_eq!(m.port_writes, vec![(0x3C8, 0x10)]);
    assert_eq!(m.executed[&CMD_OUT], 1);
}

#[test]
fn a_damaged_reply_does_not_type_keys_twice() {
    let (mut c, m) = session();
    m.lock().unwrap().faults.corrupt_replies = 1;
    assert_eq!(c.keys(&[(b'A', 0x1E)]).unwrap(), 1);
    let m = m.lock().unwrap();
    assert_eq!(m.typed(), vec![(b'A', 0x1E)]);
    assert_eq!(m.executed[&CMD_KEYS], 1);
}

#[test]
fn consecutive_identical_commands_both_run() {
    let (mut c, m) = session();
    c.port_out(0x80, &[1]).unwrap();
    c.port_out(0x80, &[1]).unwrap();
    assert_eq!(m.lock().unwrap().port_writes.len(), 2);
}

#[test]
fn busy_is_reported_not_retried() {
    let (mut c, m) = session();
    m.lock().unwrap().faults.busy = 1;
    let err = c.int(0x21, &Regs::default(), true).unwrap_err();
    assert!(matches!(err, Error::Busy), "{err}");
    assert_eq!(c.stats.retries, 0);
}

#[test]
fn a_silent_monitor_is_link_down() {
    let (mut c, m) = session();
    m.lock().unwrap().faults.ignore_attention = 100;
    let err = c.peek(0, 0, 1).unwrap_err();
    assert!(matches!(err, Error::LinkDown(_)), "{err}");
}

#[test]
fn registers_travel_both_ways() {
    let (mut c, _) = session();
    let regs = Regs { ax: 0x1234, bx: 0x5678, es: 0xB800, ..Default::default() };
    let back = c.int(0x10, &regs, false).unwrap();
    assert_eq!((back.ax, back.bx, back.es), (0x1234, 0x5678, 0xB800));
    assert!(!back.carry());
}

#[test]
fn port_reads_return_queued_values() {
    let (mut c, m) = session();
    m.lock().unwrap().ports.entry(0x3C9).or_default().extend([1, 2, 3]);
    assert_eq!(c.port_in(0x3C9, 3).unwrap(), vec![1, 2, 3]);
}

#[test]
fn typing_fills_the_bios_buffer_in_order() {
    let (mut c, m) = session();
    c.type_text("DIR\n", Duration::from_millis(50)).unwrap();
    assert_eq!(
        m.lock().unwrap().typed(),
        vec![(b'D', 0x20), (b'I', 0x17), (b'R', 0x13), (0x0D, 0x1C)]
    );
    assert!(!c.keyboard_empty().unwrap());
    m.lock().unwrap().consume_keys(4);
    assert!(c.keyboard_empty().unwrap());
}

#[test]
fn typing_reports_keys_nothing_is_reading() {
    let (mut c, m) = session();
    let err = c.type_text("this line is longer than fifteen keys", Duration::from_millis(20)).unwrap_err();
    assert!(err.to_string().contains("were not delivered"), "{err}");
    assert_eq!(m.lock().unwrap().typed().len(), 15);
}

#[test]
fn untypeable_characters_are_rejected_before_anything_is_sent() {
    let (mut c, m) = session();
    assert!(c.type_text("caf\u{e9}", Duration::from_millis(20)).is_err());
    assert!(m.lock().unwrap().typed().is_empty());
}

#[test]
fn text_screen_is_decoded_from_video_memory() {
    let (mut c, m) = session();
    {
        let mut m = m.lock().unwrap();
        m.load(0x40, 0x49, &[3]); // mode
        m.load(0x40, 0x4A, &[80, 0]); // columns
        m.load(0x40, 0x50, &[2, 1]); // cursor column 2, row 1
        m.load(0x40, 0x84, &[24]); // rows - 1
        let mut cells = vec![];
        for _ in 0..80 * 25 {
            cells.extend_from_slice(&[b' ', 0x07]);
        }
        for (i, b) in b"C>DIR".iter().enumerate() {
            cells[i * 2] = *b;
        }
        cells[80 * 2] = 0xC9; // box corner on row 1
        m.load(0xB800, 0, &cells);
    }
    let screen = c.read_text_screen().unwrap();
    assert_eq!(screen.lines.len(), 25);
    assert_eq!(screen.lines[0], "C>DIR");
    assert_eq!(screen.lines[1], "\u{2554}");
    assert_eq!((screen.state.cursor_row, screen.state.cursor_col), (1, 2));
    assert_eq!(screen.text(), "C>DIR\n\u{2554}");
    assert!(c.screenshot().is_err(), "text mode has no screenshot");
}

#[test]
fn mode_13h_becomes_a_320x200_png() {
    let (mut c, m) = session();
    m.lock().unwrap().load(0x40, 0x49, &[0x13]);
    assert!(c.read_text_screen().is_err());
    let img = c.screenshot().unwrap();
    assert_eq!((img.width, img.height), (320, 200));
    assert_eq!(&img.png[..8], b"\x89PNG\r\n\x1a\n");
}
