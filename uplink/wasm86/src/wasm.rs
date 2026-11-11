//! Minimal, zero-dependency WebAssembly 1.0 binary parser tailored for
//! `wasm32v1-none` (plus sign-extension & bulk-memory instructions).

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ValType {
    I32,
    I64,
}

impl ValType {
    /// Size in 16-bit 8086 stack words.
    pub fn words(self) -> usize {
        match self {
            ValType::I32 => 2,
            ValType::I64 => 4,
        }
    }

    /// Size in bytes.
    pub fn bytes(self) -> usize {
        self.words() * 2
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FuncType {
    pub params: Vec<ValType>,
    pub results: Vec<ValType>,
}

#[derive(Clone, Debug)]
pub struct ImportFunc {
    pub module: String,
    pub name: String,
    pub type_idx: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConstVal {
    I32(i32),
    I64(i64),
}

#[derive(Clone, Debug)]
pub struct Global {
    pub ty: ValType,
    pub mutable: bool,
    pub init: ConstVal,
}

#[derive(Clone, Debug)]
pub enum ExportKind {
    Func(u32),
    Table(u32),
    Memory(u32),
    Global(u32),
}

#[derive(Clone, Debug)]
pub struct Export {
    pub name: String,
    pub kind: ExportKind,
}

#[derive(Clone, Debug)]
pub struct ElementSegment {
    pub offset: u32,
    pub func_indices: Vec<u32>,
}

#[derive(Clone, Debug)]
pub struct DataSegment {
    pub offset: u32,
    pub bytes: Vec<u8>,
}

#[derive(Clone, Debug)]
pub struct FunctionBody {
    pub type_idx: u32,
    /// Non-parameter locals (expanded one entry per local).
    pub locals: Vec<ValType>,
    pub instructions: Vec<Instr>,
}

#[derive(Clone, Debug)]
pub struct Module {
    pub types: Vec<FuncType>,
    pub imports: Vec<ImportFunc>,
    pub funcs: Vec<FunctionBody>,
    pub table_min: u32,
    pub mem_min_pages: u32,
    pub mem_max_pages: Option<u32>,
    pub globals: Vec<Global>,
    pub exports: Vec<Export>,
    pub start_func: Option<u32>,
    pub elements: Vec<ElementSegment>,
    pub data: Vec<DataSegment>,
}

impl Module {
    pub fn func_type(&self, func_idx: u32) -> Result<&FuncType, String> {
        let idx = func_idx as usize;
        let ty_idx = if idx < self.imports.len() {
            self.imports[idx].type_idx
        } else {
            let def_idx = idx - self.imports.len();
            self.funcs
                .get(def_idx)
                .ok_or_else(|| format!("function index {func_idx} out of bounds"))?
                .type_idx
        };
        self.types
            .get(ty_idx as usize)
            .ok_or_else(|| format!("type index {ty_idx} out of bounds"))
    }
}

#[derive(Clone, Debug)]
pub enum Instr {
    Unreachable,
    Nop,
    Block(Option<ValType>),
    Loop(Option<ValType>),
    If(Option<ValType>),
    Else,
    End,
    Br(u32),
    BrIf(u32),
    BrTable { targets: Vec<u32>, default: u32 },
    Return,
    Call(u32),
    CallIndirect { type_idx: u32 },
    Drop,
    Select,

    LocalGet(u32),
    LocalSet(u32),
    LocalTee(u32),
    GlobalGet(u32),
    GlobalSet(u32),

    I32Load(u32),
    I64Load(u32),
    I32Load8S(u32),
    I32Load8U(u32),
    I32Load16S(u32),
    I32Load16U(u32),
    I64Load8S(u32),
    I64Load8U(u32),
    I64Load16S(u32),
    I64Load16U(u32),
    I64Load32S(u32),
    I64Load32U(u32),

    I32Store(u32),
    I64Store(u32),
    I32Store8(u32),
    I32Store16(u32),
    I64Store8(u32),
    I64Store16(u32),
    I64Store32(u32),

    MemorySize,
    MemoryGrow,
    MemoryCopy,
    MemoryFill,

    I32Const(i32),
    I64Const(i64),

    I32Eqz,
    I32Eq,
    I32Ne,
    I32LtS,
    I32LtU,
    I32GtS,
    I32GtU,
    I32LeS,
    I32LeU,
    I32GeS,
    I32GeU,

    I64Eqz,
    I64Eq,
    I64Ne,
    I64LtS,
    I64LtU,
    I64GtS,
    I64GtU,
    I64LeS,
    I64LeU,
    I64GeS,
    I64GeU,

    I32Clz,
    I32Ctz,
    I32Popcnt,
    I32Add,
    I32Sub,
    I32Mul,
    I32DivS,
    I32DivU,
    I32RemS,
    I32RemU,
    I32And,
    I32Or,
    I32Xor,
    I32Shl,
    I32ShrS,
    I32ShrU,
    I32Rotl,
    I32Rotr,

    I64Clz,
    I64Ctz,
    I64Popcnt,
    I64Add,
    I64Sub,
    I64Mul,
    I64DivS,
    I64DivU,
    I64RemS,
    I64RemU,
    I64And,
    I64Or,
    I64Xor,
    I64Shl,
    I64ShrS,
    I64ShrU,
    I64Rotl,
    I64Rotr,

    I32WrapI64,
    I64ExtendI32S,
    I64ExtendI32U,
    I32Extend8S,
    I32Extend16S,
    I64Extend8S,
    I64Extend16S,
    I64Extend32S,
}

struct Reader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    fn is_empty(&self) -> bool {
        self.pos >= self.buf.len()
    }

    fn u8(&mut self) -> Result<u8, String> {
        let b = *self
            .buf
            .get(self.pos)
            .ok_or_else(|| format!("unexpected EOF at byte {}", self.pos))?;
        self.pos += 1;
        Ok(b)
    }

    fn slice(&mut self, len: usize) -> Result<&'a [u8], String> {
        let end = self
            .pos
            .checked_add(len)
            .filter(|&e| e <= self.buf.len())
            .ok_or_else(|| format!("unexpected EOF reading {len} bytes at {}", self.pos))?;
        let out = &self.buf[self.pos..end];
        self.pos = end;
        Ok(out)
    }

    fn u32(&mut self) -> Result<u32, String> {
        let mut res = 0u32;
        let mut shift = 0u32;
        loop {
            let b = self.u8()?;
            if shift >= 35 || (shift == 28 && (b & 0xF0) != 0) {
                return Err("LEB128 u32 overflow".into());
            }
            res |= ((b & 0x7F) as u32) << shift;
            if b & 0x80 == 0 {
                return Ok(res);
            }
            shift += 7;
        }
    }

    fn s32(&mut self) -> Result<i32, String> {
        let mut res = 0i64;
        let mut shift = 0u32;
        loop {
            let b = self.u8()?;
            if shift >= 35 {
                return Err("LEB128 i32 overflow".into());
            }
            res |= ((b & 0x7F) as i64) << shift;
            shift += 7;
            if b & 0x80 == 0 {
                if shift < 64 && (b & 0x40) != 0 {
                    res |= !0i64 << shift;
                }
                return Ok(res as i32);
            }
        }
    }

    fn s64(&mut self) -> Result<i64, String> {
        let mut res = 0i128;
        let mut shift = 0u32;
        loop {
            let b = self.u8()?;
            if shift >= 70 {
                return Err("LEB128 i64 overflow".into());
            }
            res |= ((b & 0x7F) as i128) << shift;
            shift += 7;
            if b & 0x80 == 0 {
                if shift < 128 && (b & 0x40) != 0 {
                    res |= !0i128 << shift;
                }
                return Ok(res as i64);
            }
        }
    }

    fn str(&mut self) -> Result<String, String> {
        let len = self.u32()? as usize;
        let bytes = self.slice(len)?;
        std::str::from_utf8(bytes)
            .map(String::from)
            .map_err(|e| format!("invalid UTF-8 name: {e}"))
    }

    fn val_type(&mut self) -> Result<ValType, String> {
        match self.u8()? {
            0x7F => Ok(ValType::I32),
            0x7E => Ok(ValType::I64),
            0x7D | 0x7C => Err(
                "floating-point types (f32/f64) are not supported on the FPU-less Intel 8086; \
                 use integer math or wasm86_sdk::fixed::Fix16"
                    .into(),
            ),
            other => Err(format!("unsupported WASM value type 0x{other:02X}")),
        }
    }

    fn block_type(&mut self) -> Result<Option<ValType>, String> {
        let b = *self
            .buf
            .get(self.pos)
            .ok_or_else(|| "unexpected EOF in block type".to_string())?;
        if b == 0x40 {
            self.pos += 1;
            return Ok(None);
        }
        self.val_type().map(Some)
    }

    fn limits(&mut self) -> Result<(u32, Option<u32>), String> {
        let flags = self.u8()?;
        let min = self.u32()?;
        let max = if flags & 0x01 != 0 { Some(self.u32()?) } else { None };
        Ok((min, max))
    }

    fn const_expr(&mut self, globals: &[Global]) -> Result<ConstVal, String> {
        let op = self.u8()?;
        let val = match op {
            0x41 => ConstVal::I32(self.s32()?),
            0x42 => ConstVal::I64(self.s64()?),
            0x23 => {
                let idx = self.u32()? as usize;
                globals
                    .get(idx)
                    .ok_or_else(|| format!("global.get {idx} out of bounds in init expr"))?
                    .init
            }
            other => return Err(format!("unsupported const expr opcode 0x{other:02X}")),
        };
        let end = self.u8()?;
        if end != 0x0B {
            return Err(format!("expected end (0x0B) after const expr, got 0x{end:02X}"));
        }
        Ok(val)
    }

    fn const_u32(&mut self, globals: &[Global]) -> Result<u32, String> {
        match self.const_expr(globals)? {
            ConstVal::I32(v) => Ok(v as u32),
            ConstVal::I64(_) => Err("expected i32 const expr, got i64".into()),
        }
    }

    fn mem_offset(&mut self) -> Result<u32, String> {
        let _align = self.u32()?;
        self.u32()
    }
}

pub fn parse(wasm: &[u8]) -> Result<Module, String> {
    let mut r = Reader::new(wasm);
    if r.slice(4)? != b"\0asm" {
        return Err("not a WebAssembly binary (missing \\0asm magic)".into());
    }
    if r.slice(4)? != [1, 0, 0, 0] {
        return Err("unsupported WebAssembly version (expected version 1)".into());
    }

    let mut types = Vec::new();
    let mut imports = Vec::new();
    let mut func_types = Vec::new();
    let mut table_min = 0;
    let mut mem_min_pages = 1;
    let mut mem_max_pages = Some(1);
    let mut globals = Vec::new();
    let mut exports = Vec::new();
    let mut start_func = None;
    let mut elements = Vec::new();
    let mut funcs = Vec::new();
    let mut data = Vec::new();

    while !r.is_empty() {
        let sec_id = r.u8()?;
        let sec_len = r.u32()? as usize;
        let mut s = Reader::new(r.slice(sec_len)?);

        match sec_id {
            0 => {} // Custom section (.debug_*, name, producers, target_features)
            1 => {
                let count = s.u32()?;
                for _ in 0..count {
                    let form = s.u8()?;
                    if form != 0x60 {
                        return Err(format!("expected func type 0x60, got 0x{form:02X}"));
                    }
                    let np = s.u32()?;
                    let mut params = Vec::with_capacity(np as usize);
                    for _ in 0..np {
                        params.push(s.val_type()?);
                    }
                    let nr = s.u32()?;
                    if nr > 1 {
                        return Err("multi-value returns are not supported; compile with wasm32v1-none".into());
                    }
                    let mut results = Vec::with_capacity(nr as usize);
                    for _ in 0..nr {
                        results.push(s.val_type()?);
                    }
                    types.push(FuncType { params, results });
                }
            }
            2 => {
                let count = s.u32()?;
                for _ in 0..count {
                    let module = s.str()?;
                    let name = s.str()?;
                    let kind = s.u8()?;
                    match kind {
                        0x00 => {
                            let type_idx = s.u32()?;
                            imports.push(ImportFunc { module, name, type_idx });
                        }
                        other => {
                            return Err(format!(
                                "unsupported import kind 0x{other:02X} ({module}.{name}); only function imports are supported"
                            ))
                        }
                    }
                }
            }
            3 => {
                let count = s.u32()?;
                for _ in 0..count {
                    func_types.push(s.u32()?);
                }
            }
            4 => {
                let count = s.u32()?;
                for _ in 0..count {
                    let elem_ty = s.u8()?;
                    if elem_ty != 0x70 {
                        return Err(format!("unsupported table element type 0x{elem_ty:02X}"));
                    }
                    let (min, _) = s.limits()?;
                    table_min = table_min.max(min);
                }
            }
            5 => {
                let count = s.u32()?;
                if count > 1 {
                    return Err("multiple memories are not supported".into());
                }
                for _ in 0..count {
                    let (min, max) = s.limits()?;
                    mem_min_pages = min;
                    mem_max_pages = max;
                }
            }
            6 => {
                let count = s.u32()?;
                for _ in 0..count {
                    let ty = s.val_type()?;
                    let mutable = s.u8()? != 0;
                    let init = s.const_expr(&globals)?;
                    globals.push(Global { ty, mutable, init });
                }
            }
            7 => {
                let count = s.u32()?;
                for _ in 0..count {
                    let name = s.str()?;
                    let kind = match s.u8()? {
                        0x00 => ExportKind::Func(s.u32()?),
                        0x01 => ExportKind::Table(s.u32()?),
                        0x02 => ExportKind::Memory(s.u32()?),
                        0x03 => ExportKind::Global(s.u32()?),
                        other => return Err(format!("unknown export kind 0x{other:02X}")),
                    };
                    exports.push(Export { name, kind });
                }
            }
            8 => {
                start_func = Some(s.u32()?);
            }
            9 => {
                let count = s.u32()?;
                for _ in 0..count {
                    let flags = s.u32()?;
                    if flags != 0 {
                        return Err(format!("unsupported element segment flags {flags}"));
                    }
                    let offset = s.const_u32(&globals)?;
                    let n = s.u32()?;
                    let mut func_indices = Vec::with_capacity(n as usize);
                    for _ in 0..n {
                        func_indices.push(s.u32()?);
                    }
                    elements.push(ElementSegment { offset, func_indices });
                }
            }
            10 => {
                let count = s.u32()? as usize;
                if count != func_types.len() {
                    return Err(format!(
                        "function section has {} entries, code section has {count}",
                        func_types.len()
                    ));
                }
                for (idx, &type_idx) in func_types.iter().enumerate() {
                    let body_len = s.u32()? as usize;
                    let mut b = Reader::new(s.slice(body_len)?);
                    let decls = b.u32()?;
                    let mut locals = Vec::new();
                    for _ in 0..decls {
                        let n = b.u32()? as usize;
                        let ty = b.val_type()?;
                        if locals.len() + n > 4096 {
                            return Err(format!("too many locals in function #{idx}"));
                        }
                        locals.resize(locals.len() + n, ty);
                    }
                    let instructions = parse_instructions(&mut b, idx)?;
                    funcs.push(FunctionBody { type_idx, locals, instructions });
                }
            }
            11 => {
                let count = s.u32()?;
                for _ in 0..count {
                    let mode = s.u32()?;
                    if mode != 0 {
                        return Err("passive data segments are not supported; compile with wasm32v1-none".into());
                    }
                    let offset = s.const_u32(&globals)?;
                    let len = s.u32()? as usize;
                    let bytes = s.slice(len)?.to_vec();
                    data.push(DataSegment { offset, bytes });
                }
            }
            other => return Err(format!("unsupported WASM section id {other}")),
        }
    }

    Ok(Module {
        types,
        imports,
        funcs,
        table_min,
        mem_min_pages,
        mem_max_pages,
        globals,
        exports,
        start_func,
        elements,
        data,
    })
}

fn parse_instructions(r: &mut Reader<'_>, func_idx: usize) -> Result<Vec<Instr>, String> {
    let mut out = Vec::new();
    let mut depth: i32 = 1; // function body itself ends at depth 0

    while depth > 0 {
        let op = r.u8().map_err(|e| format!("in function #{func_idx}: {e}"))?;
        let instr = match op {
            0x00 => Instr::Unreachable,
            0x01 => Instr::Nop,
            0x02 => {
                depth += 1;
                Instr::Block(r.block_type()?)
            }
            0x03 => {
                depth += 1;
                Instr::Loop(r.block_type()?)
            }
            0x04 => {
                depth += 1;
                Instr::If(r.block_type()?)
            }
            0x05 => Instr::Else,
            0x0B => {
                depth -= 1;
                Instr::End
            }
            0x0C => Instr::Br(r.u32()?),
            0x0D => Instr::BrIf(r.u32()?),
            0x0E => {
                let n = r.u32()? as usize;
                let mut targets = Vec::with_capacity(n);
                for _ in 0..n {
                    targets.push(r.u32()?);
                }
                let default = r.u32()?;
                Instr::BrTable { targets, default }
            }
            0x0F => Instr::Return,
            0x10 => Instr::Call(r.u32()?),
            0x11 => {
                let type_idx = r.u32()?;
                let table_idx = r.u32()?;
                if table_idx != 0 {
                    return Err("only table 0 is supported in call_indirect".into());
                }
                Instr::CallIndirect { type_idx }
            }
            0x1A => Instr::Drop,
            0x1B => Instr::Select,

            0x20 => Instr::LocalGet(r.u32()?),
            0x21 => Instr::LocalSet(r.u32()?),
            0x22 => Instr::LocalTee(r.u32()?),
            0x23 => Instr::GlobalGet(r.u32()?),
            0x24 => Instr::GlobalSet(r.u32()?),

            0x28 => Instr::I32Load(r.mem_offset()?),
            0x29 => Instr::I64Load(r.mem_offset()?),
            0x2C => Instr::I32Load8S(r.mem_offset()?),
            0x2D => Instr::I32Load8U(r.mem_offset()?),
            0x2E => Instr::I32Load16S(r.mem_offset()?),
            0x2F => Instr::I32Load16U(r.mem_offset()?),
            0x30 => Instr::I64Load8S(r.mem_offset()?),
            0x31 => Instr::I64Load8U(r.mem_offset()?),
            0x32 => Instr::I64Load16S(r.mem_offset()?),
            0x33 => Instr::I64Load16U(r.mem_offset()?),
            0x34 => Instr::I64Load32S(r.mem_offset()?),
            0x35 => Instr::I64Load32U(r.mem_offset()?),

            0x36 => Instr::I32Store(r.mem_offset()?),
            0x37 => Instr::I64Store(r.mem_offset()?),
            0x3A => Instr::I32Store8(r.mem_offset()?),
            0x3B => Instr::I32Store16(r.mem_offset()?),
            0x3C => Instr::I64Store8(r.mem_offset()?),
            0x3D => Instr::I64Store16(r.mem_offset()?),
            0x3E => Instr::I64Store32(r.mem_offset()?),

            0x3F => {
                if r.u8()? != 0 {
                    return Err("non-zero memory index in memory.size".into());
                }
                Instr::MemorySize
            }
            0x40 => {
                if r.u8()? != 0 {
                    return Err("non-zero memory index in memory.grow".into());
                }
                Instr::MemoryGrow
            }

            0x41 => Instr::I32Const(r.s32()?),
            0x42 => Instr::I64Const(r.s64()?),

            0x45 => Instr::I32Eqz,
            0x46 => Instr::I32Eq,
            0x47 => Instr::I32Ne,
            0x48 => Instr::I32LtS,
            0x49 => Instr::I32LtU,
            0x4A => Instr::I32GtS,
            0x4B => Instr::I32GtU,
            0x4C => Instr::I32LeS,
            0x4D => Instr::I32LeU,
            0x4E => Instr::I32GeS,
            0x4F => Instr::I32GeU,

            0x50 => Instr::I64Eqz,
            0x51 => Instr::I64Eq,
            0x52 => Instr::I64Ne,
            0x53 => Instr::I64LtS,
            0x54 => Instr::I64LtU,
            0x55 => Instr::I64GtS,
            0x56 => Instr::I64GtU,
            0x57 => Instr::I64LeS,
            0x58 => Instr::I64LeU,
            0x59 => Instr::I64GeS,
            0x5A => Instr::I64GeU,

            0x67 => Instr::I32Clz,
            0x68 => Instr::I32Ctz,
            0x69 => Instr::I32Popcnt,
            0x6A => Instr::I32Add,
            0x6B => Instr::I32Sub,
            0x6C => Instr::I32Mul,
            0x6D => Instr::I32DivS,
            0x6E => Instr::I32DivU,
            0x6F => Instr::I32RemS,
            0x70 => Instr::I32RemU,
            0x71 => Instr::I32And,
            0x72 => Instr::I32Or,
            0x73 => Instr::I32Xor,
            0x74 => Instr::I32Shl,
            0x75 => Instr::I32ShrS,
            0x76 => Instr::I32ShrU,
            0x77 => Instr::I32Rotl,
            0x78 => Instr::I32Rotr,

            0x79 => Instr::I64Clz,
            0x7A => Instr::I64Ctz,
            0x7B => Instr::I64Popcnt,
            0x7C => Instr::I64Add,
            0x7D => Instr::I64Sub,
            0x7E => Instr::I64Mul,
            0x7F => Instr::I64DivS,
            0x80 => Instr::I64DivU,
            0x81 => Instr::I64RemS,
            0x82 => Instr::I64RemU,
            0x83 => Instr::I64And,
            0x84 => Instr::I64Or,
            0x85 => Instr::I64Xor,
            0x86 => Instr::I64Shl,
            0x87 => Instr::I64ShrS,
            0x88 => Instr::I64ShrU,
            0x89 => Instr::I64Rotl,
            0x8A => Instr::I64Rotr,

            0xA7 => Instr::I32WrapI64,
            0xAC => Instr::I64ExtendI32S,
            0xAD => Instr::I64ExtendI32U,
            0xC0 => Instr::I32Extend8S,
            0xC1 => Instr::I32Extend16S,
            0xC2 => Instr::I64Extend8S,
            0xC3 => Instr::I64Extend16S,
            0xC4 => Instr::I64Extend32S,

            0xFC => {
                let sub = r.u32()?;
                match sub {
                    0x0A => {
                        let dst_mem = r.u8()?;
                        let src_mem = r.u8()?;
                        if dst_mem != 0 || src_mem != 0 {
                            return Err("non-zero memory in memory.copy".into());
                        }
                        Instr::MemoryCopy
                    }
                    0x0B => {
                        if r.u8()? != 0 {
                            return Err("non-zero memory in memory.fill".into());
                        }
                        Instr::MemoryFill
                    }
                    other => {
                        return Err(format!(
                            "unsupported 0xFC sub-opcode {other} in function #{func_idx}"
                        ))
                    }
                }
            }
            0x43 | 0x44 | 0x5B..=0x66 | 0x8B..=0xA6 | 0xA8..=0xAB | 0xAE..=0xBF => {
                return Err(format!(
                    "floating-point instruction (0x{op:02X}) in function #{func_idx}: \
                     Intel 8086 has no FPU; use integer or wasm86_sdk::fixed::Fix16 math"
                ));
            }
            other => {
                return Err(format!(
                    "unsupported WASM opcode 0x{other:02X} in function #{func_idx}"
                ));
            }
        };
        out.push(instr);
    }

    if !r.is_empty() {
        return Err(format!("trailing bytes after end of function #{func_idx}"));
    }
    Ok(out)
}
