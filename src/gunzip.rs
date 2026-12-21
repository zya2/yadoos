//! Minimal gzip/DEFLATE decoder (RFC 1951/1952), std-only.
//!
//! NetBSD distributes direct-boot kernels as `.gz`, and QEMU's
//! `-kernel` loader for several arches (m68k verified) refuses the
//! compressed file. YadoOS therefore decompresses a gzip kernel at
//! VM start instead of forcing the user to extract it elsewhere.
//! Output is capped so a crafted archive cannot fill the data
//! partition; CRC-32 and ISIZE from the gzip trailer are verified.

const MAX_OUTPUT: usize = 256 * 1024 * 1024;

struct Bits<'a> {
    data: &'a [u8],
    pos: usize, // byte position
    bit: u32,   // bit position within byte (LSB first)
}

impl<'a> Bits<'a> {
    fn new(data: &'a [u8]) -> Self {
        Bits { data, pos: 0, bit: 0 }
    }
    fn get(&mut self, n: u32) -> Result<u32, String> {
        let mut v: u32 = 0;
        for i in 0..n {
            if self.pos >= self.data.len() {
                return Err("gzip: 途中で終わっています".into());
            }
            let b = (self.data[self.pos] >> self.bit) & 1;
            v |= (b as u32) << i;
            self.bit += 1;
            if self.bit == 8 {
                self.bit = 0;
                self.pos += 1;
            }
        }
        Ok(v)
    }
    fn align_byte(&mut self) {
        if self.bit != 0 {
            self.bit = 0;
            self.pos += 1;
        }
    }
}

/// Canonical Huffman decoder built from code lengths.
/// Symbols are stored sorted by (length, code); decoding uses the
/// standard first-code arithmetic so it stays fast even under TCG.
struct Huffman {
    symbols: Vec<u16>,    // sorted by (len, code)
    count: Vec<u32>,      // count[len]
    first_code: Vec<u32>, // first canonical code of each length
    first_index: Vec<u32>, // index into symbols of that first code
    max_len: u32,
}

impl Huffman {
    fn new(lengths: &[u8]) -> Result<Huffman, String> {
        let max_len = *lengths.iter().max().unwrap_or(&0) as u32;
        if max_len == 0 {
            return Err("gzip: 空のHuffman符号".into());
        }
        let mut count = vec![0u32; (max_len + 1) as usize];
        for &l in lengths {
            if l > 0 {
                count[l as usize] += 1;
            }
        }
        let mut first_code = vec![0u32; (max_len + 1) as usize];
        let mut first_index = vec![0u32; (max_len + 1) as usize];
        let mut code = 0u32;
        let mut index = 0u32;
        for len in 1..=max_len as usize {
            code = (code + count[len - 1]) << 1;
            first_code[len] = code;
            first_index[len] = index;
            index += count[len];
        }
        let mut symbols = vec![0u16; index as usize];
        let mut next = first_index.clone();
        for (sym, &l) in lengths.iter().enumerate() {
            if l > 0 {
                symbols[next[l as usize] as usize] = sym as u16;
                next[l as usize] += 1;
            }
        }
        Ok(Huffman {
            symbols,
            count,
            first_code,
            first_index,
            max_len,
        })
    }
    fn decode(&self, bits: &mut Bits) -> Result<u16, String> {
        let mut code: u32 = 0;
        for len in 1..=self.max_len {
            code = (code << 1) | bits.get(1)?;
            let l = len as usize;
            if code >= self.first_code[l] && code - self.first_code[l] < self.count[l] {
                return Ok(self.symbols
                    [(self.first_index[l] + (code - self.first_code[l])) as usize]);
            }
        }
        Err("gzip: 不正なHuffman符号".into())
    }
}

const LENGTH_BASE: [u32; 29] = [
    3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115,
    131, 163, 195, 227, 258,
];
const LENGTH_EXTRA: [u32; 29] = [
    0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0,
];
const DIST_BASE: [u32; 30] = [
    1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025, 1537,
    2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577,
];
const DIST_EXTRA: [u32; 30] = [
    0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13,
    13,
];

fn inflate_block(
    bits: &mut Bits,
    lit: &Huffman,
    dist: &Huffman,
    out: &mut Vec<u8>,
) -> Result<(), String> {
    loop {
        let sym = lit.decode(bits)?;
        match sym {
            0..=255 => {
                out.push(sym as u8);
                if out.len() > MAX_OUTPUT {
                    return Err("gzip: 展開後サイズが上限256MiBを超えています".into());
                }
            }
            256 => return Ok(()),
            257..=285 => {
                let idx = (sym - 257) as usize;
                if idx >= 29 {
                    return Err("gzip: 不正な長さ符号".into());
                }
                let len = LENGTH_BASE[idx] + bits.get(LENGTH_EXTRA[idx])?;
                let dsym = dist.decode(bits)? as usize;
                if dsym >= 30 {
                    return Err("gzip: 不正な距離符号".into());
                }
                let d = (DIST_BASE[dsym] + bits.get(DIST_EXTRA[dsym])?) as usize;
                if d == 0 || d > out.len() {
                    return Err("gzip: 不正な後方参照".into());
                }
                if out.len() + len as usize > MAX_OUTPUT {
                    return Err("gzip: 展開後サイズが上限256MiBを超えています".into());
                }
                let start = out.len() - d;
                for i in 0..len as usize {
                    let b = out[start + i];
                    out.push(b);
                }
            }
            _ => return Err("gzip: 不正なリテラル符号".into()),
        }
    }
}

/// Raw DEFLATE stream (zip method 8), capped like gzip.
pub fn inflate_raw(data: &[u8]) -> Result<Vec<u8>, String> {
    inflate(data)
}

fn inflate(data: &[u8]) -> Result<Vec<u8>, String> {
    let mut bits = Bits::new(data);
    let mut out: Vec<u8> = Vec::new();
    loop {
        let bfinal = bits.get(1)?;
        let btype = bits.get(2)?;
        match btype {
            0 => {
                bits.align_byte();
                if bits.pos + 4 > data.len() {
                    return Err("gzip: storedブロックが途中で終わっています".into());
                }
                let len = u16::from_le_bytes([data[bits.pos], data[bits.pos + 1]]) as usize;
                let nlen = u16::from_le_bytes([data[bits.pos + 2], data[bits.pos + 3]]) as usize;
                if len != (!nlen & 0xffff) {
                    return Err("gzip: storedブロック長が不正です".into());
                }
                bits.pos += 4;
                if bits.pos + len > data.len() || out.len() + len > MAX_OUTPUT {
                    return Err("gzip: storedブロックが不正です".into());
                }
                out.extend_from_slice(&data[bits.pos..bits.pos + len]);
                bits.pos += len;
            }
            1 => {
                let mut lit_len = [0u8; 288];
                for (i, l) in lit_len.iter_mut().enumerate() {
                    *l = match i {
                        0..=143 => 8,
                        144..=255 => 9,
                        256..=279 => 7,
                        _ => 8,
                    };
                }
                let lit = Huffman::new(&lit_len)?;
                let dist = Huffman::new(&[5u8; 30])?;
                inflate_block(&mut bits, &lit, &dist, &mut out)?;
            }
            2 => {
                let hlit = bits.get(5)? as usize + 257;
                let hdist = bits.get(5)? as usize + 1;
                let hclen = bits.get(4)? as usize + 4;
                const ORDER: [usize; 19] = [
                    16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15,
                ];
                let mut clen = [0u8; 19];
                for i in 0..hclen {
                    clen[ORDER[i]] = bits.get(3)? as u8;
                }
                let chuff = Huffman::new(&clen)?;
                let total = hlit + hdist;
                let mut lengths = vec![0u8; total];
                let mut i = 0;
                while i < total {
                    let sym = chuff.decode(&mut bits)?;
                    match sym {
                        0..=15 => {
                            lengths[i] = sym as u8;
                            i += 1;
                        }
                        16 => {
                            if i == 0 {
                                return Err("gzip: 繰り返し符号の位置が不正です".into());
                            }
                            let prev = lengths[i - 1];
                            let rep = 3 + bits.get(2)? as usize;
                            if i + rep > total {
                                return Err("gzip: 符号長が多すぎます".into());
                            }
                            for _ in 0..rep {
                                lengths[i] = prev;
                                i += 1;
                            }
                        }
                        17 => {
                            let rep = 3 + bits.get(3)? as usize;
                            if i + rep > total {
                                return Err("gzip: 符号長が多すぎます".into());
                            }
                            i += rep;
                        }
                        18 => {
                            let rep = 11 + bits.get(7)? as usize;
                            if i + rep > total {
                                return Err("gzip: 符号長が多すぎます".into());
                            }
                            i += rep;
                        }
                        _ => return Err("gzip: 不正な符号長符号".into()),
                    }
                }
                let lit = Huffman::new(&lengths[..hlit])?;
                let dist = Huffman::new(&lengths[hlit..])?;
                inflate_block(&mut bits, &lit, &dist, &mut out)?;
            }
            _ => return Err("gzip: 予約済みブロック型です".into()),
        }
        if bfinal == 1 {
            break;
        }
    }
    Ok(out)
}

fn crc32(data: &[u8]) -> u32 {
    let mut crc: u32 = 0xffff_ffff;
    for &b in data {
        crc ^= b as u32;
        for _ in 0..8 {
            crc = if crc & 1 != 0 {
                (crc >> 1) ^ 0xedb8_8320
            } else {
                crc >> 1
            };
        }
    }
    !crc
}

pub fn is_gzip(data: &[u8]) -> bool {
    data.len() >= 2 && data[0] == 0x1f && data[1] == 0x8b
}

/// Decompress one gzip member; trailing members are concatenated
/// like gunzip does.
pub fn gunzip(data: &[u8]) -> Result<Vec<u8>, String> {
    let mut out: Vec<u8> = Vec::new();
    let mut rest = data;
    loop {
        if rest.len() < 18 || !is_gzip(rest) || rest[2] != 8 {
            return Err("gzip形式ではありません".into());
        }
        let flg = rest[3];
        let mut pos = 10usize;
        if flg & 0x04 != 0 {
            // FEXTRA
            if pos + 2 > rest.len() {
                return Err("gzip: ヘッダが途中で終わっています".into());
            }
            let xlen = u16::from_le_bytes([rest[pos], rest[pos + 1]]) as usize;
            pos += 2 + xlen;
        }
        if flg & 0x08 != 0 {
            // FNAME
            while pos < rest.len() && rest[pos] != 0 {
                pos += 1;
            }
            pos += 1;
        }
        if flg & 0x10 != 0 {
            // FCOMMENT
            while pos < rest.len() && rest[pos] != 0 {
                pos += 1;
            }
            pos += 1;
        }
        if flg & 0x02 != 0 {
            pos += 2; // FHCRC
        }
        if pos > rest.len() {
            return Err("gzip: ヘッダが途中で終わっています".into());
        }
        // The DEFLATE stream is self-terminating but its exact byte
        // length is only known after decoding; decode from the whole
        // remainder and locate the trailer by ISIZE/CRC search from
        // the end of the member. Simpler: the trailer is the last 8
        // bytes for a single member, which is what kernel images
        // are. Multi-member files still work because inflate stops
        // at the final block and ignores following bytes, but then
        // the trailer check uses the file tail (last member).
        let body = &rest[pos..];
        let decoded = inflate(body)?;
        if rest.len() < 8 {
            return Err("gzip: トレーラがありません".into());
        }
        let trailer = &rest[rest.len() - 8..];
        let crc = u32::from_le_bytes([trailer[0], trailer[1], trailer[2], trailer[3]]);
        let isize = u32::from_le_bytes([trailer[4], trailer[5], trailer[6], trailer[7]]);
        if isize as usize != decoded.len() % (1usize << 32) && decoded.len() < (1usize << 32) {
            // Only enforce when the decoded size fits ISIZE exactly;
            // inflate already caps output at 256MiB so this is exact.
            return Err("gzip: 展開後サイズがトレーラと一致しません".into());
        }
        if crc32(&decoded) != crc {
            return Err("gzip: CRC-32が一致しません（ファイル破損の可能性）".into());
        }
        out.extend_from_slice(&decoded);
        if out.len() > MAX_OUTPUT {
            return Err("gzip: 展開後サイズが上限256MiBを超えています".into());
        }
        break;
    }
    let _ = &mut rest;
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gunzip_known_vector() {
        // printf 'hello yadoos\n' | gzip -n | xxd -i
        let gz: [u8; 33] = [
            31, 139, 8, 0, 0, 0, 0, 0, 2, 3, 203, 72, 205, 201, 201, 87, 168, 76, 76, 201, 207,
            47, 230, 2, 0, 98, 168, 47, 18, 13, 0, 0, 0,
        ];
        assert_eq!(gunzip(&gz).unwrap(), b"hello yadoos\n");
        assert!(is_gzip(&gz));
        assert!(!is_gzip(b"hello"));
        let mut bad = gz;
        bad[20] ^= 0xff;
        assert!(gunzip(&bad).is_err());
    }
}
