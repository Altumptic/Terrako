//! A small PE image built from parts, for tests of the loader and of `parts`.

/// Where the one section starts in memory and in the file.
pub const SECTION_RVA: u32 = 0x1000;
pub const SECTION_OFFSET: usize = 0x400;
/// Offset of the PE signature; what lies before it after the DOS header is room for a Rich header.
pub const PE_OFFSET: usize = 0x100;

pub struct TestPe {
    pub is64: bool,
    pub dll_characteristics: u16,
    /// Data directories: `(RVA, size)`; for the certificate table (4) the first number is a file offset.
    pub dirs: [(u32, u32); 16],
    /// Whether the section is executable code.
    pub code: bool,
    /// Entry point RVA.
    pub entry: u32,
    /// Contents of the section at `SECTION_RVA`.
    pub data: Vec<u8>,
    /// Bytes placed between the DOS header and the PE signature.
    pub stub: Vec<u8>,
    /// Bytes appended after the image.
    pub tail: Vec<u8>,
}

impl Default for TestPe {
    fn default() -> Self {
        TestPe {
            is64: true,
            dll_characteristics: 0,
            dirs: [(0, 0); 16],
            code: false,
            entry: 0,
            data: vec![0; 0x200],
            stub: Vec::new(),
            tail: Vec::new(),
        }
    }
}

impl TestPe {
    pub fn build(&self) -> Vec<u8> {
        let raw_size = self.data.len().max(0x200).next_multiple_of(0x200);
        let opt_size: usize = if self.is64 { 240 } else { 224 };
        let mut f = vec![0u8; SECTION_OFFSET];
        f[..2].copy_from_slice(b"MZ");
        put32(&mut f, 0x3c, PE_OFFSET as u32);
        f[0x40..0x40 + self.stub.len()].copy_from_slice(&self.stub);
        f[PE_OFFSET..PE_OFFSET + 4].copy_from_slice(b"PE\0\0");
        let coff = PE_OFFSET + 4;
        put16(&mut f, coff, if self.is64 { 0x8664 } else { 0x14c });
        put16(&mut f, coff + 2, 1); // sections
        put16(&mut f, coff + 16, opt_size as u16);
        put16(&mut f, coff + 18, 0x0102);
        let opt = coff + 20;
        put16(&mut f, opt, if self.is64 { 0x20b } else { 0x10b });
        put32(&mut f, opt + 16, self.entry);
        if self.is64 {
            put32(&mut f, opt + 24, 0x4000_0000); // image base 0x1_4000_0000
            put32(&mut f, opt + 28, 1);
        } else {
            put32(&mut f, opt + 28, 0x0040_0000);
        }
        put32(&mut f, opt + 32, 0x1000); // section alignment
        put32(&mut f, opt + 36, 0x200); // file alignment
        put16(&mut f, opt + 40, 6);
        put32(&mut f, opt + 56, SECTION_RVA + raw_size.next_multiple_of(0x1000) as u32); // size of image
        put32(&mut f, opt + 60, SECTION_OFFSET as u32); // size of headers
        put16(&mut f, opt + 68, 3); // console
        put16(&mut f, opt + 70, self.dll_characteristics);
        let dirs = opt + if self.is64 { 112 } else { 96 };
        put32(&mut f, dirs - 4, 16); // number of directories
        for (i, (rva, size)) in self.dirs.iter().enumerate() {
            put32(&mut f, dirs + i * 8, *rva);
            put32(&mut f, dirs + i * 8 + 4, *size);
        }
        let sec = opt + opt_size;
        f[sec..sec + 6].copy_from_slice(b".rdata");
        put32(&mut f, sec + 8, raw_size as u32);
        put32(&mut f, sec + 12, SECTION_RVA);
        put32(&mut f, sec + 16, raw_size as u32);
        put32(&mut f, sec + 20, SECTION_OFFSET as u32);
        put32(&mut f, sec + 36, if self.code { 0x6000_0020 } else { 0x4000_0040 });
        f.extend_from_slice(&self.data);
        f.resize(SECTION_OFFSET + raw_size, 0);
        f.extend_from_slice(&self.tail);
        f
    }
}

pub fn put16(f: &mut [u8], at: usize, v: u16) {
    f[at..at + 2].copy_from_slice(&v.to_le_bytes());
}

pub fn put32(f: &mut [u8], at: usize, v: u32) {
    f[at..at + 4].copy_from_slice(&v.to_le_bytes());
}
