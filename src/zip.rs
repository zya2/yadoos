//! Minimal zip reader for OS update packages (v0.3.0) plus the
//! CRC32 the GPT writer needs. Update packages are produced by
//! build.py with stored (uncompressed) entries, so no inflate is
//! required; deflated entries are rejected with a clear error
//! rather than silently misread. Entry names are validated
//! against path traversal.

pub fn crc32(data: &[u8]) -> u32 {
    let mut table = [0u32; 256];
    for (i, entry) in table.iter_mut().enumerate() {
        let mut c = i as u32;
        for _ in 0..8 {
            c = if c & 1 != 0 {
                0xEDB88320 ^ (c >> 1)
            } else {
                c >> 1
            };
        }
        *entry = c;
    }
    let mut crc = 0xFFFF_FFFFu32;
    for &b in data {
        crc = table[((crc ^ b as u32) & 0xFF) as usize] ^ (crc >> 8);
    }
    crc ^ 0xFFFF_FFFF
}

#[derive(Debug, Clone)]
pub struct Entry {
    pub name: String,
    pub data: Vec<u8>,
}

fn u16le(b: &[u8], off: usize) -> Option<u16> {
    Some(u16::from_le_bytes([*b.get(off)?, *b.get(off + 1)?]))
}

fn u32le(b: &[u8], off: usize) -> Option<u32> {
    Some(u32::from_le_bytes([
        *b.get(off)?,
        *b.get(off + 1)?,
        *b.get(off + 2)?,
        *b.get(off + 3)?,
    ]))
}

/// Parse a zip archive from memory. Only stored entries (method
/// 0), which is what build.py emits for update packages.
pub fn read_zip(bytes: &[u8]) -> Result<Vec<Entry>, String> {
    // Find the End Of Central Directory record (scan from the end;
    // comment is empty in our packages but tolerate one).
    let mut eocd = None;
    if bytes.len() >= 22 {
        let start = bytes.len().saturating_sub(22 + 65535);
        for i in (start..=bytes.len() - 22).rev() {
            if &bytes[i..i + 4] == b"PK\x05\x06" {
                eocd = Some(i);
                break;
            }
        }
    }
    let eocd = eocd.ok_or("zipファイルではありません（EOCDが見つかりません）")?;
    let count = u16le(bytes, eocd + 10).ok_or("zipが壊れています")? as usize;
    let cd_off = u32le(bytes, eocd + 16).ok_or("zipが壊れています")? as usize;
    if count > 64 {
        return Err("zipのエントリ数が多すぎます".into());
    }
    let mut entries = Vec::new();
    let mut total_size: u64 = 0;
    let mut pos = cd_off;
    for _ in 0..count {
        if bytes.get(pos..pos + 4) != Some(b"PK\x01\x02") {
            return Err("zipの中央ディレクトリが壊れています".into());
        }
        let method = u16le(bytes, pos + 10).ok_or("zipが壊れています")?;
        let crc = u32le(bytes, pos + 16).ok_or("zipが壊れています")?;
        let size = u32le(bytes, pos + 24).ok_or("zipが壊れています")? as usize;
        let name_len = u16le(bytes, pos + 28).ok_or("zipが壊れています")? as usize;
        let extra_len = u16le(bytes, pos + 30).ok_or("zipが壊れています")? as usize;
        let comment_len = u16le(bytes, pos + 32).ok_or("zipが壊れています")? as usize;
        let local_off = u32le(bytes, pos + 42).ok_or("zipが壊れています")? as usize;
        let name = String::from_utf8_lossy(
            bytes
                .get(pos + 46..pos + 46 + name_len)
                .ok_or("zipが壊れています")?,
        )
        .into_owned();
        if name.contains("..") || name.starts_with('/') || name.contains('\\') {
            return Err(format!("zip内の不正なパス: {name}"));
        }
        if method != 0 {
            return Err(format!(
                "{name} は圧縮されています。更新パッケージは build.py が作る無圧縮zipを使ってください"
            ));
        }
        if size > 512 * 1024 * 1024 {
            return Err(format!("{name} が大きすぎます"));
        }
        // Duplicate names make "which entry wins" ambiguous:
        // reject the package outright.
        if entries.iter().any(|e: &Entry| e.name == name) {
            return Err(format!("zip内に重複エントリがあります: {name}"));
        }
        total_size += size as u64;
        if total_size > 768 * 1024 * 1024 {
            return Err("zipの合計サイズが大きすぎます（768MiB上限）".into());
        }
        // Local header: data follows name + extra.
        if bytes.get(local_off..local_off + 4) != Some(b"PK\x03\x04") {
            return Err("zipのローカルヘッダが壊れています".into());
        }
        let lname = u16le(bytes, local_off + 26).ok_or("zipが壊れています")? as usize;
        let lextra = u16le(bytes, local_off + 28).ok_or("zipが壊れています")? as usize;
        let data_off = local_off + 30 + lname + lextra;
        let data = bytes
            .get(data_off..data_off + size)
            .ok_or("zipのデータが途中で切れています")?
            .to_vec();
        if crc32(&data) != crc {
            return Err(format!("{name} のCRCが一致しません（破損しています）"));
        }
        entries.push(Entry { name, data });
        pos += 46 + name_len + extra_len + comment_len;
    }
    Ok(entries)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn crc32_known_value() {
        assert_eq!(crc32(b"123456789"), 0xCBF43926);
        assert_eq!(crc32(b""), 0);
    }

    fn stored_zip(files: &[(&str, &[u8])]) -> Vec<u8> {
        let mut out = Vec::new();
        let mut central = Vec::new();
        for (name, data) in files {
            let local_off = out.len() as u32;
            let crc = crc32(data);
            out.extend_from_slice(b"PK\x03\x04");
            out.extend_from_slice(&20u16.to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes()); // flags
            out.extend_from_slice(&0u16.to_le_bytes()); // method stored
            out.extend_from_slice(&0u16.to_le_bytes()); // time
            out.extend_from_slice(&0u16.to_le_bytes()); // date
            out.extend_from_slice(&crc.to_le_bytes());
            out.extend_from_slice(&(data.len() as u32).to_le_bytes());
            out.extend_from_slice(&(data.len() as u32).to_le_bytes());
            out.extend_from_slice(&(name.len() as u16).to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(name.as_bytes());
            out.extend_from_slice(data);

            central.extend_from_slice(b"PK\x01\x02");
            central.extend_from_slice(&20u16.to_le_bytes());
            central.extend_from_slice(&20u16.to_le_bytes());
            central.extend_from_slice(&0u16.to_le_bytes());
            central.extend_from_slice(&0u16.to_le_bytes());
            central.extend_from_slice(&0u16.to_le_bytes());
            central.extend_from_slice(&0u16.to_le_bytes());
            central.extend_from_slice(&crc.to_le_bytes());
            central.extend_from_slice(&(data.len() as u32).to_le_bytes());
            central.extend_from_slice(&(data.len() as u32).to_le_bytes());
            central.extend_from_slice(&(name.len() as u16).to_le_bytes());
            central.extend_from_slice(&0u16.to_le_bytes()); // extra
            central.extend_from_slice(&0u16.to_le_bytes()); // comment
            central.extend_from_slice(&0u16.to_le_bytes()); // disk
            central.extend_from_slice(&0u16.to_le_bytes()); // int attr
            central.extend_from_slice(&0u32.to_le_bytes()); // ext attr
            central.extend_from_slice(&local_off.to_le_bytes());
            central.extend_from_slice(name.as_bytes());
        }
        let cd_off = out.len() as u32;
        out.extend_from_slice(&central);
        out.extend_from_slice(b"PK\x05\x06");
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&(files.len() as u16).to_le_bytes());
        out.extend_from_slice(&(files.len() as u16).to_le_bytes());
        out.extend_from_slice(&(central.len() as u32).to_le_bytes());
        out.extend_from_slice(&cd_off.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out
    }

    #[test]
    fn reject_duplicate_entries() {
        let zip = stored_zip(&[("vmlinuz", b"a"), ("vmlinuz", b"b")]);
        assert!(read_zip(&zip).is_err());
    }

    #[test]
    fn read_stored_zip() {
        let zip = stored_zip(&[("manifest.txt", b"version=0.3.0\n"), ("vmlinuz", b"KERNEL")]);
        let entries = read_zip(&zip).unwrap();
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0].name, "manifest.txt");
        assert_eq!(entries[1].data, b"KERNEL");
    }

    #[test]
    fn reject_garbage_and_traversal() {
        assert!(read_zip(b"not a zip").is_err());
        let zip = stored_zip(&[("../evil", b"x")]);
        assert!(read_zip(&zip).is_err());
    }
}
