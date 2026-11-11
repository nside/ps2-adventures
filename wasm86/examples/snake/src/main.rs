#![no_std]
#![no_main]

//! Snake in 80x25 text mode.
//!
//! Controls: arrow keys or WASD to steer, P to pause, Esc or Q to quit.
//! Eating food grows the snake, scores 10 points, and speeds the game up.

use wasm86_sdk::keyboard::Key;
use wasm86_sdk::{bios, entry, keyboard, println, speaker, video};

entry!(main);

const W: usize = 80;
const H: usize = 25;
/// Rows 1 and 24 and columns 0 and 79 are walls; row 0 is the status line.
const TOP: usize = 1;
const BOTTOM: usize = H - 1;
const CELLS: usize = W * H;
const MAX_LEN: usize = 2048;

const EMPTY: u8 = 0;
const WALL: u8 = 1;
const BODY: u8 = 2;
const FOOD: u8 = 3;

const ATTR_STATUS: u8 = 0x1F;
const ATTR_WALL: u8 = 0x09;
const ATTR_HEAD: u8 = 0x0E;
const ATTR_BODY: u8 = 0x0A;
const ATTR_FOOD: u8 = 0x0C;
const ATTR_MSG: u8 = 0x4F;

/// Frames (70 Hz) per move: starts at about 8 moves a second.
const START_FRAMES: u8 = 9;
const MIN_FRAMES: u8 = 3;
/// Food eaten between speed-ups.
const FOOD_PER_SPEEDUP: u8 = 5;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Dir {
    Up,
    Down,
    Left,
    Right,
}

impl Dir {
    fn from_key(k: Key) -> Option<Dir> {
        match (k.ascii, k.scancode) {
            (b'w' | b'W', _) | (0 | 0xE0, 0x48) => Some(Dir::Up),
            (b's' | b'S', _) | (0 | 0xE0, 0x50) => Some(Dir::Down),
            (b'a' | b'A', _) | (0 | 0xE0, 0x4B) => Some(Dir::Left),
            (b'd' | b'D', _) | (0 | 0xE0, 0x4D) => Some(Dir::Right),
            _ => None,
        }
    }

    fn opposite(self) -> Dir {
        match self {
            Dir::Up => Dir::Down,
            Dir::Down => Dir::Up,
            Dir::Left => Dir::Right,
            Dir::Right => Dir::Left,
        }
    }

    /// The neighboring cell; walls stop the snake before it can leave the screen.
    fn step(self, cell: u16) -> u16 {
        match self {
            Dir::Up => cell - W as u16,
            Dir::Down => cell + W as u16,
            Dir::Left => cell - 1,
            Dir::Right => cell + 1,
        }
    }
}

struct Rng(u16);

impl Rng {
    fn next(&mut self) -> u16 {
        let mut x = self.0;
        x ^= x << 7;
        x ^= x >> 9;
        x ^= x << 8;
        self.0 = x;
        x
    }
}

struct Game {
    grid: [u8; CELLS],
    body: [u16; MAX_LEN],
    /// Index in `body` of the head; the tail is `len - 1` entries behind it.
    head: usize,
    len: usize,
    grow: u8,
    dir: Dir,
    /// Turns typed faster than the snake moves, applied one per move.
    turns: [Dir; 2],
    n_turns: usize,
    score: u16,
    frames_per_move: u8,
    until_speedup: u8,
    rng: Rng,
}

fn put(cell: u16, ch: u8, attr: u8) {
    let cell = cell as usize;
    video::put_text_cell(cell / W, cell % W, ch, attr);
}

fn put_str(row: usize, col: usize, s: &[u8], attr: u8) {
    for (i, &ch) in s.iter().enumerate() {
        video::put_text_cell(row, col + i, ch, attr);
    }
}

fn put_num(row: usize, col: usize, mut n: u16, digits: usize, attr: u8) {
    for i in (0..digits).rev() {
        video::put_text_cell(row, col + i, b'0' + (n % 10) as u8, attr);
        n /= 10;
    }
}

impl Game {
    fn new(seed: u16) -> Game {
        let mut g = Game {
            grid: [EMPTY; CELLS],
            body: [0; MAX_LEN],
            head: 0,
            len: 0,
            grow: 4,
            dir: Dir::Right,
            turns: [Dir::Right; 2],
            n_turns: 0,
            score: 0,
            frames_per_move: START_FRAMES,
            until_speedup: FOOD_PER_SPEEDUP,
            rng: Rng(seed | 1),
        };
        for row in TOP..=BOTTOM {
            for col in 0..W {
                if row == TOP || row == BOTTOM || col == 0 || col == W - 1 {
                    g.grid[row * W + col] = WALL;
                }
            }
        }
        let start = (12 * W + 20) as u16;
        g.body[0] = start;
        g.len = 1;
        g.grid[start as usize] = BODY;
        g.place_food();
        g
    }

    fn draw_all(&self) {
        video::clear_text(0x07);
        put_str(0, 0, &[b' '; W], ATTR_STATUS);
        put_str(0, 1, b"SNAKE   Score:        Length:", ATTR_STATUS);
        put_str(0, 47, b"Arrows/WASD  P pause  Esc quit", ATTR_STATUS);
        for (i, &c) in self.grid.iter().enumerate() {
            match c {
                WALL => put(i as u16, 0xB1, ATTR_WALL),
                FOOD => put(i as u16, 0x04, ATTR_FOOD),
                _ => {}
            }
        }
        put(self.body[self.head], 0x02, ATTR_HEAD);
        self.draw_status();
        video::set_cursor(H as u8, 0);
    }

    fn draw_status(&self) {
        put_num(0, 16, self.score, 5, ATTR_STATUS);
        put_num(0, 31, self.len as u16, 4, ATTR_STATUS);
    }

    fn place_food(&mut self) {
        loop {
            let cell = (self.rng.next() % CELLS as u16) as usize;
            if self.grid[cell] == EMPTY {
                self.grid[cell] = FOOD;
                put(cell as u16, 0x04, ATTR_FOOD);
                return;
            }
        }
    }

    fn queue_turn(&mut self, d: Dir) {
        let last = if self.n_turns > 0 { self.turns[self.n_turns - 1] } else { self.dir };
        if d != last && d != last.opposite() && self.n_turns < self.turns.len() {
            self.turns[self.n_turns] = d;
            self.n_turns += 1;
        }
    }

    /// Advances one move; returns false when the snake crashes.
    fn advance(&mut self) -> bool {
        if self.n_turns > 0 {
            self.dir = self.turns[0];
            self.turns[0] = self.turns[1];
            self.n_turns -= 1;
        }
        let old_head = self.body[self.head];
        let new_head = self.dir.step(old_head);

        let tail_idx = (self.head + MAX_LEN - (self.len - 1)) % MAX_LEN;
        let tail = self.body[tail_idx];
        let growing = self.grow > 0 || self.len == MAX_LEN - 1;
        match self.grid[new_head as usize] {
            WALL => return false,
            BODY if growing || new_head != tail => return false,
            _ => {}
        }

        let ate = self.grid[new_head as usize] == FOOD;
        if self.grow > 0 && self.len < MAX_LEN - 1 {
            self.grow -= 1;
            self.len += 1;
        } else {
            self.grid[tail as usize] = EMPTY;
            put(tail, b' ', 0x07);
        }

        self.head = (self.head + 1) % MAX_LEN;
        self.body[self.head] = new_head;
        self.grid[new_head as usize] = BODY;
        if self.len > 1 {
            put(old_head, 0xDB, ATTR_BODY);
        }
        put(new_head, 0x02, ATTR_HEAD);

        if ate {
            self.score = self.score.saturating_add(10);
            self.grow += 3;
            self.until_speedup -= 1;
            if self.until_speedup == 0 {
                self.until_speedup = FOOD_PER_SPEEDUP;
                self.frames_per_move = (self.frames_per_move - 1).max(MIN_FRAMES);
            }
            speaker::tone(880);
            self.place_food();
        }
        self.draw_status();
        true
    }
}

fn crash_sound() {
    for hz in [440, 330, 247, 165] {
        speaker::beep(hz, 3);
    }
}

fn main() {
    let mut game = Game::new(bios::ticks() as u16);
    video::enter_text_mode();
    game.draw_all();

    let mut frame: u8 = 0;
    let mut paused = false;
    let mut quit = false;
    loop {
        video::wait_vsync();
        while let Some(k) = keyboard::poll() {
            if k.is_esc() || k.ascii == b'q' || k.ascii == b'Q' {
                quit = true;
            } else if k.ascii == b'p' || k.ascii == b'P' {
                paused = !paused;
                put_str(0, 40, if paused { b"PAUSED" } else { b"      " }, ATTR_STATUS);
            } else if let Some(d) = Dir::from_key(k) {
                game.queue_turn(d);
            }
        }
        if quit {
            break;
        }
        if paused {
            continue;
        }
        frame += 1;
        if frame == 2 {
            speaker::off();
        }
        if frame < game.frames_per_move {
            continue;
        }
        frame = 0;
        if !game.advance() {
            speaker::off();
            put(game.body[game.head], b'X', ATTR_MSG);
            put_str(12, 27, b"  GAME OVER - press a key  ", ATTR_MSG);
            crash_sound();
            while keyboard::poll().is_some() {}
            keyboard::wait();
            break;
        }
    }

    speaker::off();
    video::enter_text_mode();
    println!("Snake: score {}, length {}", game.score, game.len);
}
