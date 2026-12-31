//! The line discipline of a terminal, `N_TTY` in Linux.
//!
//! It sits between the keyboard of a terminal and the programs that read from it. It echoes what
//! is typed, lets people correct a line before a program gets it, turns keys such as Ctrl-C into
//! signals, and converts line ends in the output of programs.
//!
//! All buffers have their full size from the start, so that a terminal can't use up the kernel's
//! memory later.

use alloc::collections::{TryReserveError, VecDeque};
use alloc::vec::Vec;

use crate::signals::{SIGINT, SIGQUIT, SIGTSTP};
use crate::wait_queue::PollEvents;

/// Size of `struct termios`, which `TCGETS` and `TCSETS` use.
pub const TERMIOS_SIZE: usize = 36;
/// Size of `struct termios2`, which `TCGETS2` and `TCSETS2` use.
pub const TERMIOS2_SIZE: usize = 44;

/// Input that fits between the keyboard and the programs. A longer line loses characters.
const INPUT_SIZE: usize = 4096;
/// The most bytes that the input buffer has. The last character may take two.
const INPUT_CAPACITY: usize = INPUT_SIZE + 2;
/// The part of the output that is ready for the other side. Discarding the output keeps it.
pub const OUTPUT_SENT_SIZE: usize = 4095;
/// Output that fits between the programs and the other side of the terminal.
const OUTPUT_SIZE: usize = 8192 + OUTPUT_SENT_SIZE;
/// Most echoes that wait at a time, by [`Echo::size`].
const ECHO_SIZE: usize = 4096;
/// Size of the waiting echoes that makes them go out before all typed characters are processed.
/// See [`Echo::size`].
const ECHO_BATCH: usize = 256;
/// Size of the echoes that can wait while there is no room for output. After that the oldest get
/// lost.
const MAX_ECHOES: usize = 3807;

/// `c_iflag`: marks bytes of 255 by doubling them.
pub const PARMRK: u32 = 0o10;
/// `c_iflag`: clears the eighth bit of input.
pub const ISTRIP: u32 = 0o40;
/// `c_iflag`: turns newline into carriage return.
pub const INLCR: u32 = 0o100;
/// `c_iflag`: drops carriage returns.
pub const IGNCR: u32 = 0o200;
/// `c_iflag`: turns carriage return into newline.
pub const ICRNL: u32 = 0o400;
/// `c_iflag`: turns uppercase letters into lowercase ones.
pub const IUCLC: u32 = 0o1000;
/// `c_iflag`: lets Ctrl-S and Ctrl-Q stop and start the output.
pub const IXON: u32 = 0o2000;
/// `c_iflag`: lets every character start stopped output.
pub const IXANY: u32 = 0o4000;
/// `c_iflag`: erases whole UTF-8 characters.
pub const IUTF8: u32 = 0o40000;

/// `c_oflag`: converts output at all.
pub const OPOST: u32 = 0o1;
/// `c_oflag`: turns lowercase letters into uppercase ones.
pub const OLCUC: u32 = 0o2;
/// `c_oflag`: turns newline into carriage return and newline.
pub const ONLCR: u32 = 0o4;
/// `c_oflag`: turns carriage return into newline.
pub const OCRNL: u32 = 0o10;
/// `c_oflag`: drops carriage returns in the first column.
pub const ONOCR: u32 = 0o20;
/// `c_oflag`: a newline also returns to the first column.
pub const ONLRET: u32 = 0o40;
/// `c_oflag`: how to write tabs. All bits set means as spaces.
pub const TABDLY: u32 = 0o14000;

const CBAUD: u32 = 0o10017;
const CBAUDEX: u32 = 0o10000;
/// Bits to shift the input speed in `c_cflag` by.
const IBSHIFT: u32 = 16;
const B38400: u32 = 0o17;
const CSIZE: u32 = 0o60;
const CS8: u32 = 0o60;
const CREAD: u32 = 0o200;
const PARENB: u32 = 0o400;
const ADDRB: u32 = 0o4_000_000_000;

/// `c_lflag`: some characters send signals.
pub const ISIG: u32 = 0o1;
/// `c_lflag`: programs get whole lines, which people can correct before.
pub const ICANON: u32 = 0o2;
/// `c_lflag`: echoes input.
pub const ECHO: u32 = 0o10;
/// `c_lflag`: erased characters disappear.
pub const ECHOE: u32 = 0o20;
/// `c_lflag`: starts a new line after the character that erases the whole line.
pub const ECHOK: u32 = 0o40;
/// `c_lflag`: echoes newlines even without [`ECHO`].
pub const ECHONL: u32 = 0o100;
/// `c_lflag`: signals don't discard input and output.
pub const NOFLSH: u32 = 0o200;
/// `c_lflag`: stops background processes that write.
pub const TOSTOP: u32 = 0o400;
/// `c_lflag`: echoes control characters as `^X`.
pub const ECHOCTL: u32 = 0o1000;
/// `c_lflag`: shows erased characters between `\` and `/`, for terminals that print on paper.
pub const ECHOPRT: u32 = 0o2000;
/// `c_lflag`: erasing the whole line makes all its characters disappear.
pub const ECHOKE: u32 = 0o4000;
/// `c_lflag`: turns on the characters that POSIX does not have, and [`IUCLC`].
pub const IEXTEN: u32 = 0o100000;
/// `c_lflag`: the other side of the terminal processes the input.
pub const EXTPROC: u32 = 0o200000;

/// Number of control characters in `c_cc`.
const NCCS: usize = 19;
const VINTR: usize = 0;
const VQUIT: usize = 1;
const VERASE: usize = 2;
const VKILL: usize = 3;
const VEOF: usize = 4;
const VTIME: usize = 5;
const VMIN: usize = 6;
const VSTART: usize = 8;
const VSTOP: usize = 9;
const VSUSP: usize = 10;
const VEOL: usize = 11;
const VREPRINT: usize = 12;
const VWERASE: usize = 14;
const VLNEXT: usize = 15;
const VEOL2: usize = 16;

/// The value in `c_cc` that turns a control character off. Marks an end of file in the input.
const DISABLED: u8 = 0;

/// `TIOCPKT`: input was discarded.
pub const TIOCPKT_FLUSHREAD: u8 = 1;
/// `TIOCPKT`: output was discarded.
pub const TIOCPKT_FLUSHWRITE: u8 = 2;
/// `TIOCPKT`: output has stopped.
pub const TIOCPKT_STOP: u8 = 4;
/// `TIOCPKT`: output goes on.
pub const TIOCPKT_START: u8 = 8;
/// `TIOCPKT`: Ctrl-S and Ctrl-Q have no meaning any more.
pub const TIOCPKT_NOSTOP: u8 = 16;
/// `TIOCPKT`: Ctrl-S and Ctrl-Q stop and start the output.
pub const TIOCPKT_DOSTOP: u8 = 32;
/// `TIOCPKT`: the settings have changed while [`EXTPROC`] was set.
pub const TIOCPKT_IOCTL: u8 = 64;

/// Line speeds, by their number in `c_cflag`.
const SPEEDS: [u32; 31] = [
    0, 50, 75, 110, 134, 150, 200, 300, 600, 1200, 1800, 2400, 4800, 9600, 19200, 38400, 57600,
    115_200, 230_400, 460_800, 500_000, 576_000, 921_600, 1_000_000, 1_152_000, 1_500_000,
    2_000_000, 2_500_000, 3_000_000, 3_500_000, 4_000_000,
];

/// The settings of a terminal, `struct termios2`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Termios {
    pub iflag: u32,
    pub oflag: u32,
    pub cflag: u32,
    pub lflag: u32,
    /// Number of the line discipline. It has no effect.
    pub line: u8,
    pub cc: [u8; NCCS],
    pub ispeed: u32,
    pub ospeed: u32,
}

impl Default for Termios {
    fn default() -> Self {
        let mut cc = [DISABLED; NCCS];
        for (key, c) in [
            (VINTR, 0x03),  // ^C
            (VQUIT, 0x1c),  // ^\
            (VERASE, 0x7f), // Backspace
            (VKILL, 0x15),  // ^U
            (VEOF, 0x04),   // ^D
            (VMIN, 1),
            (VSTART, 0x11),   // ^Q
            (VSTOP, 0x13),    // ^S
            (VSUSP, 0x1a),    // ^Z
            (VREPRINT, 0x12), // ^R
            (13, 0x0f),       // ^O, VDISCARD, which has no effect.
            (VWERASE, 0x17),  // ^W
            (VLNEXT, 0x16),   // ^V
        ] {
            cc[key] = c;
        }
        Self {
            iflag: ICRNL | IXON,
            oflag: OPOST | ONLCR,
            cflag: B38400 | CS8 | CREAD,
            lflag: ISIG | ICANON | ECHO | ECHOE | ECHOK | ECHOCTL | ECHOKE | IEXTEN,
            line: 0,
            cc,
            ispeed: 38400,
            ospeed: 38400,
        }
    }
}

impl Termios {
    /// Encodes `struct termios2`. Its first [`TERMIOS_SIZE`] bytes are `struct termios`.
    pub fn to_bytes(&self) -> [u8; TERMIOS2_SIZE] {
        let mut out = [0; TERMIOS2_SIZE];
        out[0..4].copy_from_slice(&self.iflag.to_le_bytes());
        out[4..8].copy_from_slice(&self.oflag.to_le_bytes());
        out[8..12].copy_from_slice(&self.cflag.to_le_bytes());
        out[12..16].copy_from_slice(&self.lflag.to_le_bytes());
        out[16] = self.line;
        out[17..36].copy_from_slice(&self.cc);
        out[36..40].copy_from_slice(&self.ispeed.to_le_bytes());
        out[40..44].copy_from_slice(&self.ospeed.to_le_bytes());
        out
    }

    /// Returns these settings with the changes from a `struct termios` or `struct termios2`.
    pub fn with_bytes(&self, raw: &[u8]) -> Self {
        let mut all = self.to_bytes();
        let len = raw.len().min(TERMIOS2_SIZE);
        all[..len].copy_from_slice(&raw[..len]);
        let word = |at: usize| u32::from_le_bytes([all[at], all[at + 1], all[at + 2], all[at + 3]]);
        let mut cc = [0; NCCS];
        cc.copy_from_slice(&all[17..36]);
        let mut new = Self {
            iflag: word(0),
            oflag: word(4),
            cflag: word(8),
            lflag: word(12),
            line: all[16],
            cc,
            ispeed: word(36),
            ospeed: word(40),
        };
        let ospeed = speed(new.cflag & CBAUD, new.ospeed);
        new.ispeed = match (new.cflag >> IBSHIFT) & CBAUD {
            0 => ospeed,
            code => speed(code, new.ispeed),
        };
        new.ospeed = ospeed;
        // Pseudo-terminals always have eight bits, no parity and no addresses.
        new.cflag = new.cflag & !(CSIZE | PARENB | ADDRB) | CS8 | CREAD;
        new
    }

    const fn input(&self, flag: u32) -> bool {
        self.iflag & flag != 0
    }

    const fn output(&self, flag: u32) -> bool {
        self.oflag & flag != 0
    }

    const fn local(&self, flag: u32) -> bool {
        self.lflag & flag != 0
    }

    /// Returns `true` if Ctrl-S and Ctrl-Q stop and start the output.
    fn stops_with_usual_keys(&self) -> bool {
        self.input(IXON) && self.cc[VSTOP] == 0x13 && self.cc[VSTART] == 0x11
    }
}

/// Returns the line speed with the number `code`, or `other` if that means any other speed.
fn speed(code: u32, other: u32) -> u32 {
    if code == CBAUDEX {
        return other;
    }
    let index = if code & CBAUDEX != 0 {
        (code & !CBAUDEX) + 15
    } else {
        code
    };
    SPEEDS.get(index as usize).copied().unwrap_or(0)
}

/// Something to write to the terminal when there is room for it. What it takes depends on the
/// column at that time.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Echo {
    /// A byte that is converted like the output of programs.
    Byte(u8),
    /// A byte of 255, which is not.
    AllOnes,
    /// A control character, as `^X`.
    Control(u8),
    /// The input starts at this column.
    LineStart,
    /// The last byte did not move the cursor.
    BackColumn,
    /// Goes back over a tab. Has the columns in use since the tab before that.
    EraseTab(u8),
    /// Goes back over the first tab. Has the columns in use since the start of the input.
    EraseFirstTab(u8),
}

impl Echo {
    /// Number of bytes that Linux needs for it. Programs can notice this if they send Ctrl-S after
    /// much other input: it stops the echoes that have not gone out yet.
    const fn size(self) -> usize {
        match self {
            Self::Byte(_) => 1,
            Self::AllOnes | Self::Control(_) | Self::LineStart | Self::BackColumn => 2,
            Self::EraseTab(_) | Self::EraseFirstTab(_) => 3,
        }
    }
}

/// Which characters an editing key erases.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Erase {
    Char,
    Word,
    Line,
}

/// Which characters of the input end a line, by their position.
#[derive(Clone, Copy, Debug)]
struct LineEnds([u64; Self::WORDS]);

impl LineEnds {
    const WORDS: usize = INPUT_CAPACITY.div_ceil(64);

    /// Returns the word and the bit for `position`. Positions that are in the input at the same
    /// time have different ones.
    const fn place(position: u64) -> (usize, u64) {
        let bit = position % (64 * Self::WORDS as u64);
        ((bit / 64) as usize, 1 << (bit % 64))
    }

    const fn contains(&self, position: u64) -> bool {
        let (word, bit) = Self::place(position);
        self.0[word] & bit != 0
    }

    const fn insert(&mut self, position: u64) {
        let (word, bit) = Self::place(position);
        self.0[word] |= bit;
    }

    const fn remove(&mut self, position: u64) {
        let (word, bit) = Self::place(position);
        self.0[word] &= !bit;
    }

    const fn clear(&mut self) {
        self.0 = [0; Self::WORDS];
    }
}

/// Settings and buffers of a terminal.
#[derive(Debug)]
pub struct LineDiscipline {
    termios: Termios,
    /// One bit for each character that is more than input.
    special: [u64; 4],
    /// Input that no program has read yet. With [`ICANON`], the last line may be incomplete.
    input: VecDeque<u8>,
    /// Number of bytes that programs have read from `input`. Positions count from the first of
    /// them.
    taken: u64,
    /// Position after the last complete line.
    lines_end: u64,
    /// The last characters of complete lines.
    line_ends: LineEnds,
    /// Set if the next character has no special meaning.
    quoted: bool,
    /// Set after a `\` that starts erased characters. See [`ECHOPRT`].
    erasing: bool,
    echoes: VecDeque<Echo>,
    /// Size of all [`Self::echoes`].
    echoes_size: usize,
    /// Size of the ones that [`Self::write_echoes`] had no room for.
    late_echoes_size: usize,
    /// Output for the other side of the terminal, both from programs and echoes.
    output: VecDeque<u8>,
    /// Number of bytes in `output` that a signal key doesn't discard. They were there before the
    /// characters that are being processed.
    kept_output: usize,
    column: u32,
    /// Column that the input line starts in.
    line_column: u32,
    /// Set while the output is stopped.
    stopped: bool,
    /// Set if a program and not a key has stopped it.
    stopped_by_call: bool,
    /// Signals for the foreground process group, each one once.
    signals: Vec<u32>,
    /// Set if the other side has turned on `TIOCPKT`.
    packet_mode: bool,
    /// `TIOCPKT_*` bits that the other side has not read yet.
    packet_status: u8,
    /// What programs waiting for this terminal can do now.
    pub(crate) wake_programs: PollEvents,
    /// What the other side of the terminal can do now.
    pub(crate) wake_other_side: PollEvents,
}

/// Creates a queue with room for `capacity` elements. More would need more memory.
pub(crate) fn fixed_queue<T>(capacity: usize) -> Result<VecDeque<T>, TryReserveError> {
    let mut queue = VecDeque::new();
    queue.try_reserve_exact(capacity)?;
    Ok(queue)
}

impl LineDiscipline {
    /// Creates the state of a new terminal. Fails if there is not enough memory for its buffers.
    pub fn new() -> Result<Self, TryReserveError> {
        let mut line = Self {
            termios: Termios::default(),
            special: [0; 4],
            input: fixed_queue(INPUT_CAPACITY)?,
            taken: 0,
            lines_end: 0,
            line_ends: LineEnds([0; LineEnds::WORDS]),
            quoted: false,
            erasing: false,
            echoes: fixed_queue(ECHO_SIZE)?,
            echoes_size: 0,
            late_echoes_size: 0,
            output: fixed_queue(OUTPUT_SIZE)?,
            kept_output: 0,
            column: 0,
            line_column: 0,
            stopped: false,
            stopped_by_call: false,
            signals: Vec::new(),
            packet_mode: false,
            packet_status: 0,
            wake_programs: PollEvents::EMPTY,
            wake_other_side: PollEvents::EMPTY,
        };
        line.find_special_characters();
        Ok(line)
    }

    /// Returns the settings.
    pub const fn termios(&self) -> &Termios {
        &self.termios
    }

    /// Changes the settings.
    pub fn set_termios(&mut self, new: Termios) {
        let old = core::mem::replace(&mut self.termios, new);
        if self.packet_mode {
            let stops = new.stops_with_usual_keys();
            if stops != old.stops_with_usual_keys() {
                self.packet_status &= !(TIOCPKT_DOSTOP | TIOCPKT_NOSTOP);
                self.report(if stops {
                    TIOCPKT_DOSTOP
                } else {
                    TIOCPKT_NOSTOP
                });
            }
            if (old.lflag | new.lflag) & EXTPROC != 0 {
                self.report(TIOCPKT_IOCTL);
            }
        }
        if (old.lflag ^ new.lflag) & (ICANON | EXTPROC) != 0 {
            self.line_ends.clear();
            self.lines_end = self.taken;
            if new.local(ICANON) && !self.input.is_empty() {
                // What is there already counts as a line.
                self.lines_end = self.input_end();
                self.line_ends.insert(self.lines_end - 1);
            }
            self.erasing = false;
            self.quoted = false;
        }
        self.find_special_characters();
        if !new.input(IXON) && old.input(IXON) && !self.stopped_by_call {
            self.start();
            self.write_echoes();
        }
        self.wake_programs |= PollEvents::READABLE | PollEvents::WRITABLE;
    }

    fn find_special_characters(&mut self) {
        let t = &self.termios;
        let extended = t.local(IEXTEN);
        let editing = t.local(ICANON);
        let keys = [
            (t.input(IXON), VSTART),
            (t.input(IXON), VSTOP),
            (t.local(ISIG), VINTR),
            (t.local(ISIG), VQUIT),
            (t.local(ISIG), VSUSP),
            (editing, VERASE),
            (editing, VKILL),
            (editing, VEOF),
            (editing, VEOL),
            (editing && extended, VWERASE),
            (editing && extended, VLNEXT),
            (editing && extended, VEOL2),
            (editing && extended && t.local(ECHO), VREPRINT),
        ];
        let keys = keys.iter().map(|&(on, key)| (on, t.cc[key]));
        let line_ends = [
            (t.input(IGNCR | ICRNL), b'\r'),
            (t.input(INLCR) || editing, b'\n'),
        ];
        let mut special = [0u64; 4];
        for (on, c) in keys.chain(line_ends) {
            if on && c != DISABLED {
                special[usize::from(c >> 6)] |= 1 << (c & 63);
            }
        }
        self.special = special;
    }

    const fn is_special(&self, c: u8) -> bool {
        self.special[(c >> 6) as usize] >> (c & 63) & 1 != 0
    }

    /// Position after the last byte of input.
    fn input_end(&self) -> u64 {
        self.taken + self.input.len() as u64
    }

    /// Returns `true` if programs read whole lines.
    const fn reads_lines(&self) -> bool {
        self.termios.local(ICANON) && !self.termios.local(EXTPROC)
    }

    /// Number of bytes after the last complete line.
    fn unfinished_len(&self) -> usize {
        (self.input_end() - self.lines_end) as usize
    }

    // --- Input ---

    /// Processes the characters in `typed` until programs have to read before there is room for
    /// more. Removes them from `typed`.
    pub fn receive(&mut self, typed: &mut VecDeque<u8>) {
        self.kept_output = self.output.len().min(OUTPUT_SENT_SIZE);
        while !typed.is_empty() {
            let mut room = INPUT_SIZE.saturating_sub(self.input.len());
            if self.termios.input(PARMRK) {
                room = room.div_ceil(3);
            }
            // One place stays free.
            let mut count = room.saturating_sub(1).min(typed.len());
            if count == 0 {
                if !self.termios.local(ICANON) || self.lines_end != self.taken {
                    break;
                }
                // The line is too long. Only its last character changes, so that people can still
                // correct or end it.
                if room == 0 {
                    self.input.truncate(INPUT_SIZE - 1);
                }
                count = 1;
            }
            for _ in 0..count {
                let before = self.echoes_size;
                if let Some(c) = typed.pop_front() {
                    self.receive_byte(c);
                }
                let size = self.echoes_size;
                // Like Linux, this can miss the end of a batch if an echo takes several bytes.
                if size > before
                    && size >= ECHO_BATCH
                    && size % ECHO_BATCH <= self.late_echoes_size % ECHO_BATCH
                {
                    self.write_echoes();
                }
            }
            if self.echoes_size > self.late_echoes_size {
                self.write_echoes();
            }
            if !self.reads_lines() && !self.input.is_empty() {
                self.wake_programs |= PollEvents::READABLE;
            }
        }
    }

    fn receive_byte(&mut self, c: u8) {
        let t = self.termios;
        let quoted = core::mem::take(&mut self.quoted);
        let mut c = c;
        if t.input(ISTRIP) {
            c &= 0x7f;
        }
        if t.input(IUCLC) && t.local(IEXTEN) {
            c = to_lower(c);
        }
        if quoted {
            self.receive_plain(c);
        } else if t.local(EXTPROC) {
            self.input.push_back(c);
        } else if self.is_special(c) {
            self.receive_special(c);
        } else {
            self.receive_plain(c);
        }
    }

    fn receive_plain(&mut self, c: u8) {
        self.start_if_any_key_does();
        if self.termios.local(ECHO) {
            self.finish_erasing();
            if self.unfinished_len() == 0 {
                self.add_echo(Echo::LineStart);
            }
            self.echo(c);
        }
        self.store(c);
    }

    fn receive_special(&mut self, c: u8) {
        let t = self.termios;
        if t.input(IXON) {
            if c == t.cc[VSTART] {
                self.start();
                self.write_echoes();
                return;
            }
            if c == t.cc[VSTOP] {
                self.stop();
                return;
            }
        }
        if t.local(ISIG) {
            for (key, sig) in [(VINTR, SIGINT), (VQUIT, SIGQUIT), (VSUSP, SIGTSTP)] {
                if c == t.cc[key] {
                    self.receive_signal_key(c, sig);
                    return;
                }
            }
        }
        self.start_if_any_key_does();
        let c = match c {
            b'\r' if t.input(IGNCR) => return,
            b'\r' if t.input(ICRNL) => b'\n',
            b'\n' if t.input(INLCR) => b'\r',
            other => other,
        };
        if t.local(ICANON) && self.edit_line(c) {
            return;
        }
        if t.local(ECHO) {
            self.finish_erasing();
            if c == b'\n' {
                self.echo_raw(c);
            } else {
                if self.unfinished_len() == 0 {
                    self.add_echo(Echo::LineStart);
                }
                self.echo(c);
            }
        }
        self.store(c);
    }

    fn receive_signal_key(&mut self, c: u8, sig: u32) {
        if !self.signals.contains(&sig) {
            self.signals.push(sig);
        }
        if !self.termios.local(NOFLSH) {
            self.echoes.clear();
            self.echoes_size = 0;
            self.late_echoes_size = 0;
            self.discard_output_after(self.kept_output);
            self.discard_input();
        }
        if self.termios.input(IXON) {
            self.start();
        }
        if self.termios.local(ECHO) {
            self.echo(c);
        } else {
            // There may be some from before the output stopped.
            self.write_echoes();
        }
    }

    /// Handles the keys that edit or end a line. Returns `false` if `c` is none of them.
    fn edit_line(&mut self, c: u8) -> bool {
        let t = self.termios;
        let is = |key: usize| c == t.cc[key];
        let is_extended = |key: usize| t.local(IEXTEN) && c == t.cc[key];
        if is(VERASE) || is(VKILL) || is_extended(VWERASE) {
            let what = if is(VERASE) {
                Erase::Char
            } else if is(VWERASE) {
                Erase::Word
            } else {
                Erase::Line
            };
            self.erase(what);
        } else if is_extended(VLNEXT) {
            self.quoted = true;
            if t.local(ECHO) {
                self.finish_erasing();
                if t.local(ECHOCTL) {
                    self.echo_raw(b'^');
                    self.echo_raw(b'\x08');
                }
            }
        } else if is_extended(VREPRINT) && t.local(ECHO) {
            self.finish_erasing();
            self.echo(c);
            self.echo_raw(b'\n');
            for i in self.input.len() - self.unfinished_len()..self.input.len() {
                self.echo(self.input[i]);
            }
        } else if c == b'\n' {
            if t.local(ECHO | ECHONL) {
                self.echo_raw(c);
            }
            self.end_line(c);
        } else if is(VEOF) {
            self.end_line(DISABLED);
        } else if is(VEOL) || is_extended(VEOL2) {
            if t.local(ECHO) {
                if self.unfinished_len() == 0 {
                    self.add_echo(Echo::LineStart);
                }
                self.echo(c);
            }
            if c == 0xff && t.input(PARMRK) {
                self.input.push_back(c);
            }
            self.end_line(c);
        } else {
            return false;
        }
        true
    }

    /// Completes a line with the character `c`, or with [`DISABLED`] for an end of file.
    fn end_line(&mut self, c: u8) {
        self.line_ends.insert(self.input_end());
        self.input.push_back(c);
        self.lines_end = self.input_end();
        self.wake_programs |= PollEvents::READABLE;
    }

    fn store(&mut self, c: u8) {
        if c == 0xff && self.termios.input(PARMRK) {
            self.input.push_back(c);
        }
        self.input.push_back(c);
    }

    fn erase(&mut self, what: Erase) {
        let t = self.termios;
        if self.unfinished_len() == 0 {
            return;
        }
        let shows_erasing = t.local(ECHOK) && t.local(ECHOKE) && t.local(ECHOE);
        if what == Erase::Line && !(t.local(ECHO) && shows_erasing) {
            self.input
                .truncate(self.input.len() - self.unfinished_len());
            if t.local(ECHO) {
                self.finish_erasing();
                self.echo(t.cc[VKILL]);
                if t.local(ECHOK) {
                    self.echo_raw(b'\n');
                }
            }
            return;
        }
        let mut in_word = false;
        while self.unfinished_len() > 0 {
            let line_start = self.input.len() - self.unfinished_len();
            // A character may have several bytes.
            let mut at = self.input.len() - 1;
            while self.is_continuation(self.input[at]) && at > line_start {
                at -= 1;
            }
            let c = self.input[at];
            if self.is_continuation(c) {
                break;
            }
            if what == Erase::Word {
                if is_alphanumeric(c) || c == b'_' {
                    in_word = true;
                } else if in_word {
                    break;
                }
            }
            let erased = self.input.split_off(at);
            if t.local(ECHO) {
                self.echo_erased(what, c, &erased);
            }
            if what == Erase::Char {
                break;
            }
        }
        if self.unfinished_len() == 0 && t.local(ECHO) {
            self.finish_erasing();
        }
    }

    /// Shows that the character `c`, with the bytes `erased`, is no longer part of the input.
    fn echo_erased(&mut self, what: Erase, c: u8, erased: &VecDeque<u8>) {
        let t = self.termios;
        if t.local(ECHOPRT) {
            if !self.erasing {
                self.echo_raw(b'\\');
                self.erasing = true;
            }
            self.echo(c);
            for &byte in erased.iter().skip(1) {
                self.echo_raw(byte);
                self.add_echo(Echo::BackColumn);
            }
        } else if what == Erase::Char && !t.local(ECHOE) {
            self.echo(t.cc[VERASE]);
        } else if c == b'\t' {
            let mut columns = 0u32;
            let mut after_tab = false;
            for i in (self.input.len() - self.unfinished_len()..self.input.len()).rev() {
                let c = self.input[i];
                if c == b'\t' {
                    after_tab = true;
                    break;
                }
                if is_control(c) {
                    if t.local(ECHOCTL) {
                        columns += 2;
                    }
                } else if !self.is_continuation(c) {
                    columns += 1;
                }
            }
            let columns = (columns & 7) as u8;
            self.add_echo(if after_tab {
                Echo::EraseTab(columns)
            } else {
                Echo::EraseFirstTab(columns)
            });
        } else {
            let columns = match (is_control(c), t.local(ECHOCTL)) {
                (true, true) => 2,
                (true, false) => 0,
                (false, _) => 1,
            };
            for _ in 0..columns {
                for byte in *b"\x08 \x08" {
                    self.echo_raw(byte);
                }
            }
        }
    }

    fn finish_erasing(&mut self) {
        if core::mem::take(&mut self.erasing) {
            self.echo_raw(b'/');
        }
    }

    const fn is_continuation(&self, c: u8) -> bool {
        self.termios.input(IUTF8) && c & 0xc0 == 0x80
    }

    /// Returns `true` if a program can read something now, even if that is an end of file.
    pub fn has_input(&self) -> bool {
        if self.reads_lines() {
            self.lines_end != self.taken
        } else {
            !self.input.is_empty()
        }
    }

    /// Returns `true` if `poll` reports input.
    pub fn is_readable(&self) -> bool {
        let cc = &self.termios.cc;
        if self.reads_lines() || cc[VTIME] > 0 || cc[VMIN] == 0 {
            self.has_input()
        } else {
            self.input.len() >= usize::from(cc[VMIN])
        }
    }

    /// Returns the fewest bytes that a read waits for, and the time between them in tenths of a
    /// second. `None` if programs read whole lines.
    pub fn min_and_time(&self) -> Option<(usize, u8)> {
        let cc = &self.termios.cc;
        (!self.termios.local(ICANON)).then(|| (usize::from(cc[VMIN]), cc[VTIME]))
    }

    /// Returns the number that `FIONREAD` reports.
    pub fn input_len(&self) -> usize {
        if !self.reads_lines() {
            return self.input.len();
        }
        let ready = (self.taken..self.lines_end).zip(&self.input);
        let is_eof = |&(at, &c): &(u64, &u8)| c == DISABLED && self.line_ends.contains(at);
        (self.lines_end - self.taken) as usize - ready.filter(is_eof).count()
    }

    /// Takes up to `max` bytes of input for a program, and at most one line. The result is empty
    /// at an end of file.
    pub fn read(&mut self, max: usize) -> Vec<u8> {
        if !self.reads_lines() {
            let count = max.min(self.input.len());
            let mut data = self.take_input(count);
            let is_eof = data.len() == 1 && data[0] == self.termios.cc[VEOF];
            if self.termios.local(ICANON) && is_eof && self.input.is_empty() {
                data.clear();
            }
            return data;
        }
        let ready = (self.lines_end - self.taken) as usize;
        let count = max.min(ready);
        let mut positions = self.taken..self.taken + count as u64;
        match positions.find(|&at| self.line_ends.contains(at)) {
            Some(end) => {
                self.line_ends.remove(end);
                let mut line = self.take_input((end - self.taken) as usize + 1);
                if line.last() == Some(&DISABLED) {
                    line.pop();
                }
                line
            }
            None => {
                let data = self.take_input(count);
                // An end of file right after what the program has asked for belongs to that.
                let ends_here = self.line_ends.contains(self.taken);
                if ends_here && self.input.front() == Some(&DISABLED) {
                    self.line_ends.remove(self.taken);
                    self.take_input(1);
                }
                data
            }
        }
    }

    fn take_input(&mut self, count: usize) -> Vec<u8> {
        self.taken += count as u64;
        self.input.drain(..count).collect()
    }

    /// Discards the input that no program has read yet.
    pub fn discard_input(&mut self) {
        self.input.clear();
        self.line_ends.clear();
        self.lines_end = self.taken;
        self.erasing = false;
        self.report(TIOCPKT_FLUSHREAD);
    }

    // --- Output ---

    /// Returns the number of bytes that there is room for, or 0 while the output is stopped.
    pub fn output_room(&self) -> usize {
        if self.stopped {
            0
        } else {
            OUTPUT_SIZE.saturating_sub(self.output.len())
        }
    }

    /// Writes output of a program, as much as there is room for. Returns how much that was.
    pub fn write(&mut self, data: &[u8]) -> usize {
        self.write_echoes();
        if self.output_room() == 0 {
            return 0;
        }
        let count = if self.termios.output(OPOST) {
            let written = data.iter().take_while(|&&c| self.convert(c));
            written.count()
        } else {
            let count = data.len().min(self.output_room());
            self.output.extend(&data[..count]);
            count
        };
        if count > 0 {
            self.wake_other_side |= PollEvents::READABLE;
        }
        count
    }

    /// Converts and writes one byte. Returns `false` if there is not enough room.
    fn convert(&mut self, c: u8) -> bool {
        let t = self.termios;
        let room = self.output_room();
        if room == 0 {
            return false;
        }
        let mut c = c;
        match c {
            b'\n' => {
                if t.output(ONLRET) {
                    self.column = 0;
                }
                if t.output(ONLCR) {
                    if room < 2 {
                        return false;
                    }
                    self.column = 0;
                    self.output.push_back(b'\r');
                }
                self.line_column = self.column;
            }
            b'\r' => {
                if t.output(ONOCR) && self.column == 0 {
                    return true;
                }
                if t.output(OCRNL) {
                    c = b'\n';
                }
                if !t.output(OCRNL) || t.output(ONLRET) {
                    self.column = 0;
                    self.line_column = 0;
                }
            }
            b'\t' => {
                let spaces = 8 - (self.column & 7);
                if t.oflag & TABDLY == TABDLY {
                    if room < spaces as usize {
                        return false;
                    }
                    self.output.extend((1..spaces).map(|_| b' '));
                    c = b' ';
                }
                self.column = self.column.wrapping_add(spaces);
            }
            b'\x08' => self.column = self.column.saturating_sub(1),
            _ if is_control(c) => {}
            _ => {
                if t.output(OLCUC) {
                    c = to_upper(c);
                }
                if !self.is_continuation(c) {
                    self.column = self.column.wrapping_add(1);
                }
            }
        }
        self.output.push_back(c);
        true
    }

    fn add_echo(&mut self, echo: Echo) {
        if self.echoes_size + echo.size() > ECHO_SIZE {
            // Only `VREPRINT` keys in a long line get here. Linux overwrites the oldest echoes.
            self.write_echoes();
        }
        self.echoes.push_back(echo);
        self.echoes_size += echo.size();
    }

    fn echo_raw(&mut self, c: u8) {
        self.add_echo(match c {
            0xff => Echo::AllOnes,
            c => Echo::Byte(c),
        });
    }

    fn echo(&mut self, c: u8) {
        if self.termios.local(ECHOCTL) && is_control(c) && c != b'\t' {
            self.add_echo(Echo::Control(c));
        } else {
            self.echo_raw(c);
        }
    }

    /// Writes the waiting echoes that there is room for.
    pub fn write_echoes(&mut self) {
        let before = self.output.len();
        while let Some(&echo) = self.echoes.front() {
            if !self.write_echo(echo) {
                break;
            }
            self.echoes.pop_front();
            self.echoes_size -= echo.size();
        }
        while self.echoes_size > MAX_ECHOES {
            let lost = self.echoes.pop_front();
            self.echoes_size -= lost.map_or(0, Echo::size);
        }
        self.late_echoes_size = self.echoes_size;
        if self.output.len() > before {
            self.wake_other_side |= PollEvents::READABLE;
        }
    }

    /// Returns `false` if there is not enough room.
    fn write_echo(&mut self, echo: Echo) -> bool {
        let room = self.output_room();
        match echo {
            Echo::Byte(c) if self.termios.output(OPOST) => return self.convert(c),
            Echo::Byte(c) => {
                if room == 0 {
                    return false;
                }
                self.output.push_back(c);
            }
            Echo::AllOnes => {
                if room == 0 {
                    return false;
                }
                self.output.push_back(0xff);
                self.column = self.column.wrapping_add(1);
            }
            Echo::Control(c) => {
                if room < 2 {
                    return false;
                }
                self.output.extend([b'^', c ^ 0o100]);
                self.column = self.column.wrapping_add(2);
            }
            Echo::LineStart => self.line_column = self.column,
            Echo::BackColumn => self.column = self.column.saturating_sub(1),
            Echo::EraseTab(columns) | Echo::EraseFirstTab(columns) => {
                let is_first = matches!(echo, Echo::EraseFirstTab(_));
                let start = if is_first { self.line_column } else { 0 };
                let back = 8 - (start.wrapping_add(u32::from(columns)) & 7);
                if room < back as usize {
                    return false;
                }
                self.output.extend((0..back).map(|_| b'\x08'));
                self.column = self.column.saturating_sub(back);
            }
        }
        true
    }

    /// Stops the output.
    pub fn stop(&mut self) {
        if !self.stopped {
            self.stopped = true;
            self.packet_status &= !TIOCPKT_START;
            self.report(TIOCPKT_STOP);
        }
    }

    /// Starts the output again, unless [`Self::pause`] has stopped it.
    fn start(&mut self) {
        if self.stopped && !self.stopped_by_call {
            self.stopped = false;
            self.packet_status &= !TIOCPKT_STOP;
            self.report(TIOCPKT_START);
            self.wake_programs |= PollEvents::WRITABLE;
        }
    }

    fn start_if_any_key_does(&mut self) {
        if self.stopped && self.termios.input(IXON) && self.termios.input(IXANY) {
            self.start();
            self.write_echoes();
        }
    }

    /// Stops the output until [`Self::resume`], whatever people type.
    pub fn pause(&mut self) {
        self.stopped_by_call = true;
        self.stop();
    }

    /// Undoes [`Self::pause`].
    pub fn resume(&mut self) {
        if core::mem::take(&mut self.stopped_by_call) {
            self.start();
        }
    }

    /// Returns `true` while the output is stopped.
    pub const fn is_stopped(&self) -> bool {
        self.stopped
    }

    /// Discards output, except for the part that is ready for the other side.
    pub fn discard_output(&mut self) {
        self.discard_output_after(OUTPUT_SENT_SIZE);
    }

    fn discard_output_after(&mut self, len: usize) {
        self.output.truncate(len);
        self.report(TIOCPKT_FLUSHWRITE);
        self.wake_programs |= PollEvents::WRITABLE;
    }

    /// Discards all output that the other side has not read.
    pub fn discard_unread_output(&mut self) {
        self.output.clear();
        self.wake_programs |= PollEvents::WRITABLE;
    }

    /// Returns the control character that asks the other side to stop or start.
    pub const fn flow_character(&self, start: bool) -> u8 {
        self.termios.cc[if start { VSTART } else { VSTOP }]
    }

    /// Writes one byte, even while a key has stopped the output. For [`Self::flow_character`].
    pub fn write_urgent(&mut self, c: u8) {
        let was_stopped = self.stopped;
        self.start();
        if self.output_room() > 0 {
            self.output.push_back(c);
            self.wake_other_side |= PollEvents::READABLE;
        }
        if was_stopped {
            self.stop();
        }
    }

    // --- The other side ---

    /// Turns `TIOCPKT` on or off.
    pub fn set_packet_mode(&mut self, on: bool) {
        if on && !self.packet_mode {
            self.packet_status = 0;
        }
        self.packet_mode = on;
    }

    /// Returns `true` if the other side has turned on `TIOCPKT`.
    pub const fn packet_mode(&self) -> bool {
        self.packet_mode
    }

    fn report(&mut self, status: u8) {
        if self.packet_mode {
            self.packet_status |= status;
            self.wake_other_side |= PollEvents::READABLE | PollEvents::PRI;
        }
    }

    /// Returns `true` if the other side has a `TIOCPKT` status to read.
    pub const fn has_packet_status(&self) -> bool {
        self.packet_mode && self.packet_status != 0
    }

    /// Returns the number of bytes that the other side can read, without those of `TIOCPKT`.
    pub fn output_len(&self) -> usize {
        self.output.len()
    }

    /// Takes up to `max` bytes for the other side.
    pub fn read_output(&mut self, max: usize) -> Vec<u8> {
        if max == 0 {
            return Vec::new();
        }
        let mut data = Vec::new();
        let mut max = max;
        if self.packet_mode {
            data.push(core::mem::take(&mut self.packet_status));
            if data[0] != 0 {
                return data;
            }
            max -= 1;
        }
        let count = max.min(self.output.len());
        data.extend(self.output.drain(..count));
        if count > 0 {
            self.wake_programs |= PollEvents::WRITABLE;
        }
        data
    }

    /// Takes the signals to send to the foreground process group.
    pub fn take_signals(&mut self) -> Vec<u32> {
        core::mem::take(&mut self.signals)
    }
}

/// Like the kernel's `iscntrl`, which knows Latin-1.
const fn is_control(c: u8) -> bool {
    c < 0x20 || c == 0x7f
}

const fn is_upper(c: u8) -> bool {
    c.is_ascii_uppercase() || (c >= 0xc0 && c <= 0xde && c != 0xd7)
}

const fn is_lower(c: u8) -> bool {
    c.is_ascii_lowercase() || (c >= 0xdf && c != 0xf7)
}

const fn is_alphanumeric(c: u8) -> bool {
    c.is_ascii_digit() || is_upper(c) || is_lower(c)
}

const fn to_lower(c: u8) -> u8 {
    if is_upper(c) {
        c + 0x20
    } else {
        c
    }
}

const fn to_upper(c: u8) -> u8 {
    if is_lower(c) {
        c - 0x20
    } else {
        c
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::string::ToString;
    use alloc::vec;

    /// A terminal with the usual settings after `change`.
    fn with(change: impl FnOnce(&mut Termios)) -> LineDiscipline {
        let mut line = LineDiscipline::new().unwrap();
        let mut termios = *line.termios();
        change(&mut termios);
        line.set_termios(termios);
        line
    }

    /// A terminal that gives programs each byte as it is.
    fn raw() -> LineDiscipline {
        with(|t| {
            t.iflag = 0;
            t.oflag = 0;
            t.lflag = 0;
        })
    }

    /// Types `keys`, and returns what is left of them.
    fn send(line: &mut LineDiscipline, keys: &[u8]) -> Vec<u8> {
        let mut typed = keys.iter().copied().collect();
        line.receive(&mut typed);
        typed.into()
    }

    /// Types `keys`, and returns the echo.
    fn echo(line: &mut LineDiscipline, keys: &[u8]) -> Vec<u8> {
        assert!(send(line, keys).is_empty());
        line.read_output(usize::MAX)
    }

    /// Returns what the other side shows for the output `data`.
    fn shown(line: &mut LineDiscipline, data: &[u8]) -> Vec<u8> {
        assert_eq!(line.write(data), data.len());
        line.read_output(usize::MAX)
    }

    #[test]
    fn programs_get_whole_lines() {
        let mut line = LineDiscipline::new().unwrap();
        assert_eq!(echo(&mut line, b"one"), b"one");
        assert!(!line.has_input() && !line.is_readable());
        assert_eq!(line.input_len(), 0);
        assert_eq!(echo(&mut line, b"\rtwo\nthree"), b"\r\ntwo\r\nthree");
        assert!(line.has_input() && line.is_readable());
        assert_eq!(line.input_len(), 8);
        assert_eq!(line.read(100), b"one\n");
        assert_eq!(line.read(2), b"tw");
        assert_eq!(line.read(100), b"o\n");
        assert!(!line.has_input());
    }

    #[test]
    fn an_end_of_file_ends_the_line_without_a_character() {
        let mut line = LineDiscipline::new().unwrap();
        assert_eq!(echo(&mut line, b"ab\x04\x04c\n"), b"abc\r\n");
        assert_eq!(line.input_len(), 4);
        assert_eq!(line.read(100), b"ab");
        assert!(line.has_input());
        assert_eq!(line.read(100), b"");
        assert_eq!(line.read(100), b"c\n");
        // It belongs to the read that takes the last byte before it.
        send(&mut line, b"ab\x04");
        assert_eq!(line.read(2), b"ab");
        assert!(!line.has_input());
    }

    #[test]
    fn keys_correct_the_line() {
        for (keys, shown, input) in [
            (&b"ab\x7fc\n"[..], &b"ab\x08 \x08c\r\n"[..], &b"ac\n"[..]),
            (b"\x7f\n", b"\r\n", b"\n"),
            // A control character takes two columns.
            (b"a\x01\x7f\n", b"a^A\x08 \x08\x08 \x08\r\n", b"a\n"),
            (
                b"a b_1 \x17\n",
                b"a b_1 \x08 \x08\x08 \x08\x08 \x08\x08 \x08\r\n",
                b"a \n",
            ),
            (
                b"abc\x15d\n",
                b"abc\x08 \x08\x08 \x08\x08 \x08d\r\n",
                b"d\n",
            ),
            // Quoted characters have no special meaning.
            (b"\x16\x7f\x16\x03\n", b"^\x08^?^\x08^C\r\n", b"\x7f\x03\n"),
            (b"ab\x12c\n", b"ab^R\r\nabc\r\n", b"abc\n"),
            // Goes back to the column of the tab.
            (
                b"ab\t\x7fc\n",
                b"ab\t\x08\x08\x08\x08\x08\x08c\r\n",
                b"abc\n",
            ),
            (
                b"\ta\t\x7f\n",
                b"\ta\t\x08\x08\x08\x08\x08\x08\x08\r\n",
                b"\ta\n",
            ),
        ] {
            let mut line = LineDiscipline::new().unwrap();
            assert_eq!(
                echo(&mut line, keys).escape_ascii().to_string(),
                shown.escape_ascii().to_string()
            );
            assert_eq!(line.read(100), input);
        }
    }

    #[test]
    fn a_tab_is_erased_up_to_where_the_line_starts() {
        let mut line = LineDiscipline::new().unwrap();
        assert_eq!(shown(&mut line, b"$ "), b"$ ");
        assert_eq!(
            echo(&mut line, b"a\t\x7f"),
            b"a\t\x08\x08\x08\x08\x08".as_slice()
        );
    }

    #[test]
    fn other_ways_to_show_erased_characters() {
        // Without ECHOE only the key is shown, and without ECHOKE a new line starts.
        let mut line = with(|t| t.lflag &= !(ECHOE | ECHOKE));
        assert_eq!(echo(&mut line, b"ab\x7f\x15"), b"ab^?^U\r\n");
        // On paper, erased characters stay visible.
        let mut line = with(|t| t.lflag |= ECHOPRT);
        assert_eq!(echo(&mut line, b"abc\x7f\x7fd\n"), b"abc\\cb/d\r\n");
        assert_eq!(line.read(100), b"ad\n");
        assert_eq!(echo(&mut line, b"a\x7f"), b"a\\a/");
    }

    #[test]
    fn whole_utf8_characters_are_erased() {
        let mut line = with(|t| t.iflag |= IUTF8);
        let keys = "é€\x7f\x7f\x7fx\n";
        assert_eq!(
            echo(&mut line, keys.as_bytes()),
            "é€\x08 \x08\x08 \x08x\r\n".as_bytes()
        );
        assert_eq!(line.read(100), b"x\n");
        let mut line = LineDiscipline::new().unwrap();
        echo(&mut line, "é\x7f\n".as_bytes());
        assert_eq!(line.read(100), b"\xc3\n");
    }

    #[test]
    fn keys_send_signals_and_discard_input_and_output() {
        let mut line = LineDiscipline::new().unwrap();
        assert_eq!(line.write(b"out"), 3);
        assert_eq!(echo(&mut line, b"a\nb\x03"), b"out^C");
        assert_eq!(line.take_signals(), [SIGINT]);
        // That includes the echo of keys that arrive together with this one.
        assert_eq!(echo(&mut line, b"\x1c\x1a"), b"^Z");
        assert_eq!(line.take_signals(), [SIGQUIT, SIGTSTP]);
        assert!(line.take_signals().is_empty());
        assert!(!line.has_input());

        let mut line = with(|t| t.lflag |= NOFLSH);
        assert_eq!(echo(&mut line, b"a\nb\x03\n"), b"a\r\nb^C\r\n");
        assert_eq!(line.take_signals(), [SIGINT]);
        assert_eq!(line.read(100), b"a\n");
        assert_eq!(line.read(100), b"b\n");

        let mut line = with(|t| t.lflag &= !ISIG);
        echo(&mut line, b"\x03\n");
        assert!(line.take_signals().is_empty());
        assert_eq!(line.read(100), b"\x03\n");
    }

    #[test]
    fn raw_input_arrives_unchanged() {
        let mut line = raw();
        let all: Vec<u8> = (0..=255).collect();
        assert_eq!(echo(&mut line, &all), b"");
        assert!(line.take_signals().is_empty());
        assert_eq!(line.read(1000), all);
        assert_eq!(shown(&mut line, &all), all);
    }

    #[test]
    fn a_minimum_makes_poll_wait() {
        let mut line = raw();
        assert_eq!(line.min_and_time(), Some((1, 0)));
        let mut termios = *line.termios();
        termios.cc[VMIN] = 3;
        line.set_termios(termios);
        send(&mut line, b"ab");
        assert!(line.has_input() && !line.is_readable());
        assert_eq!(line.min_and_time(), Some((3, 0)));
        // With a time between bytes, the first byte counts.
        termios.cc[VTIME] = 1;
        line.set_termios(termios);
        assert!(line.is_readable());
        assert_eq!(LineDiscipline::new().unwrap().min_and_time(), None);
    }

    #[test]
    fn input_can_be_converted() {
        for (iflag, input) in [
            (0, &b"A\r\n"[..]),
            (ICRNL, b"A\n\n"),
            (INLCR, b"A\r\r"),
            (IGNCR | ICRNL, b"A\n"),
            (IUCLC, b"a\r\n"),
        ] {
            let mut line = raw();
            let mut termios = *line.termios();
            termios.iflag = iflag;
            termios.lflag = IEXTEN;
            line.set_termios(termios);
            send(&mut line, b"A\r\n");
            assert_eq!(line.read(100), input, "{iflag:o}");
        }
        let mut line = with(|t| {
            t.iflag = ISTRIP;
            t.lflag = 0;
        });
        send(&mut line, b"\xc1");
        assert_eq!(line.read(100), b"A");
        let mut line = with(|t| {
            t.iflag = PARMRK;
            t.lflag = 0;
        });
        send(&mut line, b"\xffa");
        assert_eq!(line.read(100), b"\xff\xffa");
    }

    #[test]
    fn output_can_be_converted() {
        for (oflag, output) in [
            (0, &b"\ra\tb\r\n"[..]),
            (OPOST, b"\ra\tb\r\n"),
            (OPOST | ONLCR, b"\ra\tb\r\r\n"),
            (OPOST | OCRNL, b"\na\tb\n\n"),
            (OPOST | ONOCR, b"a\tb\r\n"),
            (OPOST | OLCUC, b"\rA\tB\r\n"),
            (OPOST | TABDLY, b"\ra       b\r\n"),
        ] {
            let mut line = with(|t| t.oflag = oflag);
            assert_eq!(shown(&mut line, b"\ra\tb\r\n"), output, "{oflag:o}");
        }
        // The carriage return after a newline is dropped only if the newline returned.
        let mut line = with(|t| t.oflag = OPOST | ONOCR | ONLRET);
        assert_eq!(shown(&mut line, b"a\n\r"), b"a\n");
        let mut line = with(|t| t.oflag = OPOST | ONOCR);
        assert_eq!(shown(&mut line, b"a\n\r"), b"a\n\r");
    }

    #[test]
    fn keys_stop_and_start_the_output() {
        let mut line = LineDiscipline::new().unwrap();
        assert_eq!(echo(&mut line, b"\x13"), b"");
        assert!(line.is_stopped());
        assert_eq!(line.output_room(), 0);
        assert_eq!(line.write(b"a"), 0);
        assert_eq!(echo(&mut line, b"b"), b"");
        assert_eq!(echo(&mut line, b"\x11"), b"b");
        assert_eq!(shown(&mut line, b"a"), b"a");
        // Other keys start it only with IXANY.
        let mut line = with(|t| t.iflag |= IXANY);
        assert_eq!(echo(&mut line, b"\x13b"), b"b");
        // If a program has stopped it, no key starts it.
        line.pause();
        assert_eq!(echo(&mut line, b"\x11"), b"");
        assert!(line.is_stopped());
        line.resume();
        assert_eq!(shown(&mut line, b"a"), b"a");
        // Turning the keys off starts it as well.
        let mut line = LineDiscipline::new().unwrap();
        echo(&mut line, b"\x13b");
        let mut termios = *line.termios();
        termios.iflag &= !IXON;
        line.set_termios(termios);
        assert_eq!(line.read_output(100), b"b");
        assert_eq!(echo(&mut line, b"\x13"), b"^S");
    }

    #[test]
    fn an_urgent_byte_goes_out_while_a_key_has_stopped_the_output() {
        let mut line = LineDiscipline::new().unwrap();
        assert_eq!(line.flow_character(false), 0x13);
        assert_eq!(line.flow_character(true), 0x11);
        send(&mut line, b"\x13");
        line.write_urgent(0x13);
        assert!(line.is_stopped());
        assert_eq!(line.read_output(100), b"\x13");
        line.pause();
        line.write_urgent(0x13);
        assert_eq!(line.output_len(), 0);
    }

    #[test]
    fn full_buffers_keep_the_rest_for_later() {
        let mut line = raw();
        let keys = [b'x'; INPUT_SIZE + 10];
        assert_eq!(send(&mut line, &keys).len(), 11);
        assert_eq!(line.read(10).len(), 10);
        assert_eq!(send(&mut line, &keys).len(), INPUT_SIZE);
        assert_eq!(line.write(&[b'y'; 2 * OUTPUT_SIZE]), OUTPUT_SIZE);
        assert_eq!(line.write(b"y"), 0);
        assert_eq!(line.output_room(), 0);
        assert_eq!(line.read_output(10).len(), 10);
        assert_eq!(line.output_room(), 10);
    }

    #[test]
    fn a_line_that_is_too_long_can_still_be_ended() {
        let mut line = with(|t| t.lflag &= !ECHO);
        let mut keys = vec![b'x'; INPUT_SIZE + 10];
        keys.push(b'\n');
        assert!(send(&mut line, &keys).is_empty());
        let input = line.read(2 * INPUT_SIZE);
        assert_eq!(input.len(), INPUT_SIZE);
        assert_eq!(input.last(), Some(&b'\n'));
        // If there is a line to read, the next one waits instead.
        assert!(send(&mut line, b"a\n").is_empty());
        assert!(!send(&mut line, &keys).is_empty());
        assert_eq!(line.read(100), b"a\n");
    }

    #[test]
    fn echoes_wait_for_room_and_the_oldest_get_lost() {
        let mut line = with(|t| t.lflag = ECHO | ECHOCTL);
        assert_eq!(line.write(&[b'y'; OUTPUT_SIZE]), OUTPUT_SIZE);
        send(&mut line, &[b'a'; 200]);
        assert_eq!(line.output_len(), OUTPUT_SIZE);
        line.read_output(usize::MAX);
        send(&mut line, b"b");
        let mut echoes = vec![b'a'; 200];
        echoes.push(b'b');
        assert_eq!(line.read_output(usize::MAX), echoes);

        assert_eq!(line.write(&[b'y'; OUTPUT_SIZE]), OUTPUT_SIZE);
        for _ in 0..3 {
            line.read(INPUT_SIZE);
            send(&mut line, &[b'a'; INPUT_SIZE - 1]);
        }
        assert_eq!(line.echoes.len(), MAX_ECHOES);
        // Control characters take twice the space.
        line.read(INPUT_SIZE);
        send(&mut line, &[1; INPUT_SIZE - 1]);
        assert_eq!(line.echoes.len(), MAX_ECHOES / 2);
        line.read(INPUT_SIZE);
        line.read_output(usize::MAX);
        send(&mut line, b"b");
        assert_eq!(
            line.read_output(usize::MAX),
            [&b"^A".repeat(MAX_ECHOES / 2)[..], b"b"].concat()
        );
    }

    #[test]
    fn signal_keys_start_the_output_again() {
        for echoes in [0, ECHO] {
            let mut line = with(|t| t.lflag |= NOFLSH);
            assert_eq!(echo(&mut line, b"\x13ab"), b"");
            let mut termios = *line.termios();
            termios.lflag = termios.lflag & !ECHO | echoes;
            line.set_termios(termios);
            let expected: &[u8] = if echoes == 0 { b"ab" } else { b"ab^C" };
            assert_eq!(echo(&mut line, b"\x03"), expected);
        }
    }

    #[test]
    fn many_lines_arrive_as_they_were_typed() {
        let mut state = 7u64;
        let mut next = move |below: usize| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            (state >> 11) as usize % below
        };
        let mut line = LineDiscipline::new().unwrap();
        // What programs have to read, without the lines that they have read in full.
        let mut lines: VecDeque<Vec<u8>> = VecDeque::new();
        for _ in 0..20_000 {
            match next(10) {
                0..5 if line.input.len() < INPUT_SIZE - 100 => {
                    let mut text = vec![b'a'; next(40)];
                    if next(3) == 0 {
                        // This newline is a part of the line.
                        text.extend(b"\n");
                        send(&mut line, &text[..text.len() - 1]);
                        send(&mut line, b"\x16\n");
                    } else {
                        send(&mut line, &text);
                    }
                    if next(4) == 0 {
                        send(&mut line, b"\x04");
                    } else {
                        send(&mut line, b"\n");
                        text.push(b'\n');
                    }
                    lines.push_back(text);
                }
                5 if next(20) == 0 => {
                    line.discard_input();
                    lines.clear();
                }
                _ => {
                    let len = lines.iter().map(Vec::len).sum::<usize>();
                    assert_eq!(line.input_len(), len);
                    let Some(mut text) = lines.pop_front() else {
                        assert!(!line.has_input());
                        continue;
                    };
                    let max = 1 + next(50);
                    if text.len() > max {
                        lines.push_front(text.split_off(max));
                    }
                    assert_eq!(line.read(max), text);
                }
            }
            line.read_output(usize::MAX);
        }
    }

    #[test]
    fn buffers_never_grow() {
        let capacities = |line: &LineDiscipline| {
            [
                line.input.capacity(),
                line.output.capacity(),
                line.echoes.capacity(),
            ]
        };
        let line_with_every_flag = |lflag: u32| {
            with(|t| {
                t.iflag |= PARMRK;
                t.lflag |= lflag;
            })
        };
        let long_line = [b'a'; 3000];
        let many = 2 * INPUT_SIZE;
        for lflag in [0, NOFLSH, ECHOPRT] {
            for keys in [
                vec![0x03; many],
                [0x03, 0x1c, 0x1a].repeat(many),
                [&long_line[..], &[0x12; 2048]].concat(),
                [&b"\x01".repeat(4000)[..], &[0x12; 64]].concat(),
                vec![b'\n'; many],
                vec![0x04; many],
                [&b"\x16\xff".repeat(many)[..], b"\n"].concat(),
                vec![0xff; many],
                [&b"\t".repeat(4000)[..], &[0x7f; 4000]].concat(),
                [&b"a\tb ".repeat(1000)[..], &[0x17; 1000], &[0x15]].concat(),
            ] {
                let mut line = line_with_every_flag(lflag);
                let old = capacities(&line);
                for stopped in [false, true] {
                    if stopped {
                        line.pause();
                    }
                    send(&mut line, &keys);
                    line.write(&vec![b'\n'; 2 * OUTPUT_SIZE]);
                    send(&mut line, &keys);
                    assert_eq!(capacities(&line), old, "{lflag:#o} {:?}", &keys[..3]);
                    assert!(line.take_signals().len() <= 3);
                }
            }
        }
    }

    #[test]
    fn showing_a_long_line_again_and_again_loses_no_echo_while_there_is_room() {
        let mut line = LineDiscipline::new().unwrap();
        let mut long_line = vec![b'a'; 3000];
        long_line[0] = b'b';
        assert_eq!(echo(&mut line, &long_line), long_line);
        // The second and the third need more than there is room for in the waiting echoes.
        let shown = [b"^R\r\n", &long_line[..]].concat();
        assert_eq!(echo(&mut line, &[0x12; 3]), shown.repeat(3));
    }

    #[test]
    fn many_echoes_go_out_before_a_later_ctrl_s_stops_them() {
        let echoed = |keys: &[u8]| {
            echo(
                &mut LineDiscipline::new().unwrap(),
                &[keys, b"\x13"].concat(),
            )
        };
        // The start of a line counts as two bytes.
        assert_eq!(echoed(&[b'a'; ECHO_BATCH - 3]), b"");
        assert_eq!(echoed(&[b'a'; ECHO_BATCH - 2]), [b'a'; ECHO_BATCH - 2]);
        assert_eq!(echoed(&[b'a'; ECHO_BATCH + 9]), [b'a'; ECHO_BATCH - 2]);
        // This jumps over the end of the first batch.
        let mut keys = [b'a'; ECHO_BATCH];
        keys[ECHO_BATCH - 3] = 1;
        assert_eq!(echoed(&keys), b"");
    }

    #[test]
    fn unfinished_input_becomes_a_line_when_programs_stop_reading_lines_and_start_again() {
        let mut line = LineDiscipline::new().unwrap();
        send(&mut line, b"ab");
        let lines = *line.termios();
        let mut bytes = lines;
        bytes.lflag &= !ICANON;
        line.set_termios(bytes);
        assert!(line.has_input());
        line.set_termios(lines);
        assert_eq!(line.input_len(), 2);
        assert_eq!(line.read(100), b"ab");
    }

    #[test]
    fn packet_mode_reports_changes() {
        let mut line = LineDiscipline::new().unwrap();
        line.discard_output();
        line.set_packet_mode(true);
        assert!(line.packet_mode() && !line.has_packet_status());
        line.write(b"abc");
        assert_eq!(line.read_output(3), b"\0ab");
        assert_eq!(line.read_output(1), b"\0");
        send(&mut line, b"\x13");
        assert!(line.has_packet_status());
        assert_eq!(line.read_output(100), [TIOCPKT_STOP]);
        assert_eq!(line.read_output(100), b"\0c");
        send(&mut line, b"\x11");
        assert_eq!(line.read_output(100), [TIOCPKT_START]);
        line.discard_input();
        line.discard_output();
        assert_eq!(
            line.read_output(100),
            [TIOCPKT_FLUSHREAD | TIOCPKT_FLUSHWRITE]
        );
        let usual = *line.termios();
        let mut other = usual;
        other.iflag &= !IXON;
        line.set_termios(other);
        assert_eq!(line.read_output(100), [TIOCPKT_NOSTOP]);
        other = usual;
        other.lflag |= EXTPROC;
        line.set_termios(other);
        assert_eq!(line.read_output(100), [TIOCPKT_DOSTOP | TIOCPKT_IOCTL]);
        // Then the other side handles all keys.
        assert_eq!(echo(&mut line, b"\x7f\x03"), b"\0");
        assert_eq!(line.read(100), b"\x7f\x03");
        line.set_packet_mode(false);
        line.write(b"x");
        assert_eq!(line.read_output(100), b"x");
    }

    #[test]
    fn settings_have_the_format_of_linux() {
        let usual = Termios::default();
        let raw = usual.to_bytes();
        assert_eq!(raw[..4], 0x500u32.to_le_bytes());
        assert_eq!(raw[4..8], 5u32.to_le_bytes());
        assert_eq!(raw[8..12], 0xbfu32.to_le_bytes());
        assert_eq!(raw[12..16], 0x8a3bu32.to_le_bytes());
        assert_eq!(
            raw[17..36],
            *b"\x03\x1c\x7f\x15\x04\0\x01\0\x11\x13\x1a\0\x12\x0f\x17\x16\0\0\0"
        );
        assert_eq!(usual.with_bytes(&raw), usual);
        assert_eq!(usual.with_bytes(&raw[..TERMIOS_SIZE]), usual);

        // Pseudo-terminals always have eight bits and no parity.
        let mut other = usual;
        other.cflag = 0o10001 | PARENB | ADDRB;
        let other = usual.with_bytes(&other.to_bytes());
        assert_eq!(other.cflag, 0o10001 | CS8 | CREAD);
        assert_eq!((other.ispeed, other.ospeed), (57600, 57600));
        // Any other speed is in its own field.
        let mut other = usual;
        other.cflag = CBAUDEX | CBAUDEX << IBSHIFT;
        (other.ispeed, other.ospeed) = (1234, 5678);
        let other = usual.with_bytes(&other.to_bytes());
        assert_eq!((other.ispeed, other.ospeed), (1234, 5678));
        assert_eq!(speed(0o17, 1), 38400);
        assert_eq!(speed(0o10017, 1), 4_000_000);
    }

    #[test]
    fn changes_wake_those_who_wait() {
        let mut line = LineDiscipline::new().unwrap();
        let mut woken = |change: &mut dyn FnMut(&mut LineDiscipline)| {
            line.wake_programs = PollEvents::EMPTY;
            line.wake_other_side = PollEvents::EMPTY;
            change(&mut line);
            (line.wake_programs, line.wake_other_side)
        };
        let (none, readable) = (PollEvents::EMPTY, PollEvents::READABLE);
        let writable = PollEvents::WRITABLE;
        let mut typed = |keys: &'static [u8]| {
            woken(&mut |line: &mut LineDiscipline| assert!(send(line, keys).is_empty()))
        };
        assert_eq!(typed(b"a"), (none, readable));
        assert_eq!(typed(b"\n"), (readable, readable));
        assert_eq!(typed(b"\x13"), (none, none));
        assert_eq!(typed(b"\x11"), (writable, none));
        let mut read = |max| woken(&mut |line| drop(line.read_output(max)));
        assert_eq!(read(1), (writable, none));
        assert_eq!(read(0), (none, none));
        assert_eq!(
            woken(&mut |line| assert_eq!(line.write(b"x"), 1)),
            (none, readable)
        );
        assert_eq!(woken(&mut LineDiscipline::discard_output), (writable, none));
    }
}
