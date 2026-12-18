//! User-space minidump (`.dmp`) metadata reader.
//!
//! Only the exception record and module paths are read. Stack/heap memory,
//! environment blocks and in-memory strings are never touched, and no
//! symbols/PDB files are fetched. Explicitly dropped 64-bit `PAGEDU64` kernel
//! dumps (Triage, Full, Kernel and Bitmap) are also decoded read-only; automatic
//! scans never pick them up.

use std::collections::HashSet;
use std::fs::{self, File};
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::time::SystemTime;

use chrono::{DateTime, Local, Utc};
use kdmp_parser::gxa::Gxa;
use kdmp_parser::parse::KernelDumpParser;
use minidump::{Minidump, MinidumpException, MinidumpModule, MinidumpModuleList, Module};
use walkdir::WalkDir;

use crate::model::Signal;

const MAX_DUMPS: usize = 6;
const DUMP_HEADER64_SIZE: u64 = 0x2000;
const DUMP_HEADER64_READ: usize = 0x1000;
const TRIAGE_HEADER_SIZE: usize = 0x80;
const IMAGE_FILE_MACHINE_AMD64: u32 = 0x8664;
const TRIAGE_CONTEXT_RIP: usize = 0xf8;
const DUMP_CONTEXT_RIP: u64 = 0x348 + TRIAGE_CONTEXT_RIP as u64;
const DUMP_EXCEPTION_ADDRESS: u64 = 0xf00 + 0x10;

/// GPU/display modules that make MPO/HAGS context useful for a minidump.
/// Bare `d3d11`/`d3d12` stay out of the global report markers because every
/// System32 DLL would match them.
pub const GPU_MODULE_MARKERS: &[&str] = &[
    "nvlddmkm", "amdkmd", "igdkmd", "igfx", "d3d11", "d3d12", "dxgi", "dxgkrnl",
];

fn is_dmp_file(path: &Path) -> bool {
    path.extension()
        .is_some_and(|ext| ext.eq_ignore_ascii_case("dmp"))
}

/// Kernel dumps start with `PAGEDU64` on 64-bit Windows; user-mode dumps start
/// with `MDMP`.
fn read_at(file: &mut File, offset: u64, length: usize) -> Option<Vec<u8>> {
    file.seek(SeekFrom::Start(offset)).ok()?;
    let mut bytes = vec![0u8; length];
    let mut filled = 0usize;
    while filled < length {
        let read = file.read(&mut bytes[filled..]).ok()?;
        if read == 0 {
            break;
        }
        filled += read;
    }
    bytes.truncate(filled);
    Some(bytes)
}

fn read_u32(bytes: &[u8], offset: usize) -> Option<u32> {
    let slice = bytes.get(offset..offset + 4)?;
    Some(u32::from_le_bytes(slice.try_into().ok()?))
}

fn read_u64(bytes: &[u8], offset: usize) -> Option<u64> {
    let slice = bytes.get(offset..offset + 8)?;
    Some(u64::from_le_bytes(slice.try_into().ok()?))
}

fn read_i64(bytes: &[u8], offset: usize) -> Option<i64> {
    read_u64(bytes, offset).map(|value| value as i64)
}

fn read_u64_at(file: &mut File, offset: u64) -> Option<u64> {
    let bytes = read_at(file, offset, 8)?;
    read_u64(&bytes, 0)
}

fn is_saved_crashes_dir(path: &Path) -> bool {
    let mut parts = path.components().rev();
    let crashes = parts.next().is_some_and(|part| {
        part.as_os_str()
            .to_string_lossy()
            .eq_ignore_ascii_case("Crashes")
    });
    let saved = parts.next().is_some_and(|part| {
        part.as_os_str()
            .to_string_lossy()
            .eq_ignore_ascii_case("Saved")
    });
    crashes && saved
}

fn collect_dumps(root: &Path, max_depth: usize, found: &mut Vec<(PathBuf, SystemTime)>) {
    for entry in WalkDir::new(root)
        .max_depth(max_depth)
        .into_iter()
        .flatten()
    {
        if !entry.file_type().is_file() || !is_dmp_file(entry.path()) {
            continue;
        }
        if let Some(modified) = entry.metadata().ok().and_then(|meta| meta.modified().ok()) {
            found.push((entry.path().to_path_buf(), modified));
        }
    }
}

/// User-space dump locations only. Never machine-wide kernel dump folders.
pub fn scan(root: &Path) -> Vec<Signal> {
    if root.is_file() {
        if !is_dmp_file(root) {
            return Vec::new();
        }
        return parse_dump(root, true).into_iter().collect();
    }
    if !root.exists() {
        return Vec::new();
    }

    let is_default_local = dirs::data_local_dir().is_some_and(|dir| dir.as_path() == root);
    let mut found: Vec<(PathBuf, SystemTime)> = Vec::new();

    if is_default_local {
        // UE stores dumps in <game>\Saved\Crashes\<crash>\*.dmp. Discover the
        // crash folders (bounded) instead of reading every file in Local.
        for entry in WalkDir::new(root).max_depth(4).into_iter().flatten() {
            if entry.file_type().is_dir() && is_saved_crashes_dir(entry.path()) {
                collect_dumps(entry.path(), 3, &mut found);
            }
        }
        // Windows LocalDumps for any user-mode application.
        collect_dumps(&root.join("CrashDumps"), 1, &mut found);
    } else {
        // A folder the user dropped explicitly: keep the broad search bounded.
        collect_dumps(root, 5, &mut found);
    }

    // Newest first, path breaks ties, and the cap stays deterministic.
    found.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    let mut seen = HashSet::new();
    found
        .into_iter()
        .filter(|(path, _)| seen.insert(path.clone()))
        .take(MAX_DUMPS)
        .filter_map(|(path, _)| parse_dump(&path, false))
        .collect()
}

fn parse_dump(path: &Path, explicit: bool) -> Option<Signal> {
    let mtime = fs::metadata(path)
        .and_then(|meta| meta.modified())
        .ok()
        .map(DateTime::<Local>::from)
        .unwrap_or_else(Local::now);

    let mut file = match File::open(path) {
        Ok(file) => file,
        Err(error) => {
            if explicit && error.kind() == std::io::ErrorKind::PermissionDenied {
                return Some(access_denied_signal(mtime));
            }
            return None;
        }
    };

    let mut head = [0u8; 8];
    let read = match file.read(&mut head) {
        Ok(read) => read,
        Err(error) => {
            if explicit && error.kind() == std::io::ErrorKind::PermissionDenied {
                return Some(access_denied_signal(mtime));
            }
            return None;
        }
    };
    if read >= 8 && &head == b"PAGEDU64" {
        return parse_kernel_dump(path, &mut file, explicit, mtime);
    }
    if head.starts_with(b"PAGE") {
        return explicit.then(|| {
            unsupported_kernel_signal(
                mtime,
                "Kernel PAGEDUMP dump is not supported; only 64-bit PAGEDU64 dumps are read.",
            )
        });
    }

    let dump = Minidump::read_path(path).ok()?;
    let exception = dump.get_stream::<MinidumpException>().ok()?;
    let code = exception.raw.exception_record.exception_code;
    let address = exception.raw.exception_record.exception_address;

    let time = dump_time(dump.header.time_date_stamp).unwrap_or(mtime);
    let modules = dump.get_stream::<MinidumpModuleList>().ok();
    let faulting = modules
        .as_ref()
        .and_then(|list| module_for_address(list, address));
    let faulting_name = faulting.map(|module| module_basename(&module.name));
    let process = process_name(path, modules.as_ref());

    let mut signal = Signal::new("dmp", time);
    signal.provider = faulting_name
        .clone()
        .unwrap_or_else(|| "Minidump".to_owned());
    signal
        .fields
        .insert("ExceptionCode".to_owned(), format!("0x{code:08X}"));
    if let Some(name) = &process {
        signal.fields.insert("AppName".to_owned(), name.clone());
    }
    if let Some(name) = &faulting_name {
        signal
            .fields
            .insert("FaultingModule".to_owned(), name.clone());
    }

    let mut detail = format!("User-mode minidump: 0x{code:08X} at 0x{address:016X}");
    if let Some(name) = &faulting_name {
        detail.push_str(&format!("; faulting module {name}"));
    }

    if let Some(list) = &modules {
        let mut gpu: Vec<String> = Vec::new();
        for module in list.iter() {
            if is_gpu_module(&module.name) {
                let name = module_basename(&module.name);
                if !gpu.contains(&name) {
                    gpu.push(name);
                }
            }
        }
        if !gpu.is_empty() {
            detail.push_str(&format!("; GPU modules: {}", gpu.join(", ")));
        }

        signal.loaded_modules = list
            .iter()
            .map(|module| module.name.clone())
            .filter(|name| !crate::sources::wer::is_system_dll_path(name))
            .collect();
    }

    signal.detail = detail;
    Some(signal)
}

fn parse_kernel_dump(
    path: &Path,
    file: &mut File,
    explicit: bool,
    mtime: DateTime<Local>,
) -> Option<Signal> {
    // Kernel dumps are only ever inspected when the user drops one by hand.
    if !explicit {
        return None;
    }
    let Some(header) = read_at(file, 0, DUMP_HEADER64_READ) else {
        return explicit
            .then(|| unsupported_kernel_signal(mtime, "Kernel dump header is unreadable."));
    };
    if header.len() < 0x1000 {
        return explicit.then(|| {
            unsupported_kernel_signal(mtime, "Kernel PAGEDU64 dump header is incomplete.")
        });
    }
    let Some(code) = read_u32(&header, 0x38) else {
        return explicit
            .then(|| unsupported_kernel_signal(mtime, "Kernel dump has no bugcheck code."));
    };
    let Some(parameters) = read_parameters(&header) else {
        return explicit
            .then(|| unsupported_kernel_signal(mtime, "Kernel dump parameters are incomplete."));
    };
    let Some(dump_type) = read_u32(&header, 0xf98) else {
        return explicit.then(|| unsupported_kernel_signal(mtime, "Kernel dump type is missing."));
    };
    let time = read_i64(&header, 0xfa8)
        .and_then(filetime_to_local)
        .unwrap_or(mtime);
    // Context records are only decoded for AMD64; another machine type still
    // gets the bugcheck code, but no guessed faulting driver.
    let is_amd64 = read_u32(&header, 0x30) == Some(IMAGE_FILE_MACHINE_AMD64);

    match dump_type {
        4 => parse_triage_dump(file, code, parameters, time, is_amd64),
        1 | 2 | 5 => {
            let kind = match dump_type {
                1 => "Full",
                2 => "Kernel",
                _ => "Bitmap",
            };
            parse_full_kernel_dump(path, code, parameters, time, kind, is_amd64)
        }
        _ => explicit.then(|| {
            unsupported_kernel_signal(
                time,
                &format!("Kernel dump type {dump_type} is not supported."),
            )
        }),
    }
}

fn parse_triage_dump(
    file: &mut File,
    code: u32,
    parameters: [u64; 4],
    time: DateTime<Local>,
    is_amd64: bool,
) -> Option<Signal> {
    let triage = read_at(file, DUMP_HEADER64_SIZE, TRIAGE_HEADER_SIZE);
    let mut faulting = None;
    if let (true, Some(triage)) = (is_amd64, triage) {
        let rip = triage_context_rip(file, &triage).or_else(|| triage_exception_rip(file, &triage));
        if let Some(rip) = rip {
            faulting = triage_driver_for_rip(file, &triage, rip);
        }
    }
    Some(kernel_dump_signal(
        time, code, parameters, "Triage", faulting,
    ))
}

fn parse_full_kernel_dump(
    path: &Path,
    header_code: u32,
    header_parameters: [u64; 4],
    header_time: DateTime<Local>,
    kind: &str,
    is_amd64: bool,
) -> Option<Signal> {
    let parsed = KernelDumpParser::new(path).ok();
    let (code, parameters, time, rip) = match parsed.as_ref() {
        Some(parser) => {
            let headers = parser.headers();
            (
                if headers.bug_check_code == 0 {
                    header_code
                } else {
                    headers.bug_check_code
                },
                if headers
                    .bug_check_code_parameters
                    .iter()
                    .all(|value| *value == 0)
                {
                    header_parameters
                } else {
                    headers.bug_check_code_parameters
                },
                filetime_to_local(headers.system_time).unwrap_or(header_time),
                {
                    let context_rip = parser.context_record().rip;
                    if context_rip == 0 {
                        parser.exception_record().exception_address
                    } else {
                        context_rip
                    }
                },
            )
        }
        None => (header_code, header_parameters, header_time, 0),
    };
    let faulting = parsed
        .as_ref()
        .filter(|_| is_amd64)
        .and_then(|parser| kernel_module_for_rip(parser, rip));
    Some(kernel_dump_signal(time, code, parameters, kind, faulting))
}

fn kernel_module_for_rip(parser: &KernelDumpParser, rip: u64) -> Option<String> {
    if rip == 0 {
        return None;
    }
    parser.kernel_modules().find_map(|(range, name)| {
        let start = range.start.u64();
        let end = range.end.u64();
        (rip >= start && rip < end).then(|| module_basename(name))
    })
}

fn triage_context_rip(file: &mut File, triage: &[u8]) -> Option<u64> {
    if let Some(offset) = read_u32(triage, 0x0c).filter(|offset| *offset != 0) {
        if let Some(rip) = read_u64_at(file, offset as u64 + TRIAGE_CONTEXT_RIP as u64) {
            if rip != 0 {
                return Some(rip);
            }
        }
    }
    let rip = read_u64_at(file, DUMP_CONTEXT_RIP)?;
    (rip != 0).then_some(rip)
}

fn triage_exception_rip(file: &mut File, triage: &[u8]) -> Option<u64> {
    if let Some(offset) = read_u32(triage, 0x10).filter(|offset| *offset != 0) {
        if let Some(address) = read_u64_at(file, offset as u64 + 0x10) {
            if address != 0 {
                return Some(address);
            }
        }
    }
    let address = read_u64_at(file, DUMP_EXCEPTION_ADDRESS)?;
    (address != 0).then_some(address)
}

/// `DriverNameOffset` in a real Windows 11 Triage dump is an absolute file
/// offset into the string pool (verified on a live dump: entries pointed at
/// 0x18618/0x18638 with `StringPoolOffset` 0x18618), not a pool-relative
/// index. `read_driver_name` therefore validates the offset against the
/// absolute pool range.
fn triage_driver_for_rip(file: &mut File, triage: &[u8], rip: u64) -> Option<String> {
    let driver_list = read_u32(triage, 0x30)? as u64;
    let driver_count = (read_u32(triage, 0x34)? as usize).min(4096);
    let string_pool = read_u32(triage, 0x38)? as u64;
    let string_pool_size = read_u32(triage, 0x3c)? as u64;
    let file_len = file.metadata().ok()?.len();
    let pool_end = string_pool.saturating_add(string_pool_size).min(file_len);

    for index in 0..driver_count {
        let Some(entry_offset) = driver_list.checked_add(index as u64 * 0x90) else {
            break;
        };
        let Some(entry) = read_at(file, entry_offset, 0x90) else {
            break;
        };
        let Some(base) = read_u64(&entry, 0x38) else {
            break;
        };
        let Some(size) = read_u32(&entry, 0x48) else {
            break;
        };
        if rip < base || rip >= base.saturating_add((size as u64).max(1)) {
            continue;
        }
        let Some(name_offset) = read_u32(&entry, 0x00) else {
            break;
        };
        if let Some(name) = read_driver_name(file, name_offset as u64, string_pool, pool_end) {
            return Some(name);
        }
    }

    let broken = read_u32(triage, 0x40).filter(|offset| *offset != 0)?;
    read_driver_name(file, broken as u64, string_pool, pool_end)
}

fn read_driver_name(
    file: &mut File,
    name_offset: u64,
    pool_start: u64,
    pool_end: u64,
) -> Option<String> {
    if name_offset < pool_start || name_offset.checked_add(4)? > pool_end {
        return None;
    }
    let length = read_at(file, name_offset, 4)?;
    let chars = read_u32(&length, 0)? as usize;
    if chars == 0 || chars > 500 {
        return None;
    }
    // The whole UTF-16 name, including its length prefix, must stay inside the
    // declared string pool. A truncated/corrupt dump must not borrow bytes from
    // the driver list or any other structure and report them as a driver name.
    let byte_len = chars.checked_mul(2)?;
    let name_end = name_offset
        .checked_add(4)?
        .checked_add(u64::try_from(byte_len).ok()?)?;
    if name_end > pool_end {
        return None;
    }
    let bytes = read_at(file, name_offset + 4, byte_len)?;
    if bytes.len() < byte_len {
        return None;
    }
    let units: Vec<u16> = bytes
        .as_chunks::<2>()
        .0
        .iter()
        .map(|pair| u16::from_le_bytes(*pair))
        .collect();
    let name = String::from_utf16_lossy(&units);
    let name = crate::sources::evt::sanitize_invisible(name.trim_end_matches('\0'));
    (!name.is_empty()).then_some(name)
}

fn read_parameters(header: &[u8]) -> Option<[u64; 4]> {
    Some([
        read_u64(header, 0x40)?,
        read_u64(header, 0x48)?,
        read_u64(header, 0x50)?,
        read_u64(header, 0x58)?,
    ])
}

fn kernel_dump_signal(
    time: DateTime<Local>,
    code: u32,
    parameters: [u64; 4],
    kind: &str,
    faulting: Option<String>,
) -> Signal {
    let mut signal = Signal::new("dmp", time);
    signal.provider = faulting.clone().unwrap_or_else(|| "Minidump".to_owned());
    signal
        .fields
        .insert("Kind".to_owned(), "kernel_bsod".to_owned());
    signal
        .fields
        .insert("BugcheckCode".to_owned(), format!("0x{code:08X}"));
    for (index, parameter) in parameters.iter().enumerate() {
        signal.fields.insert(
            format!("BugCheckParameter{}", index + 1),
            format!("0x{parameter:016X}"),
        );
    }
    signal.fields.insert("DumpType".to_owned(), kind.to_owned());
    if let Some(name) = &faulting {
        signal
            .fields
            .insert("FaultingModule".to_owned(), name.clone());
    }

    let mut detail = format!(
        "Kernel BSOD dump ({kind}): BSOD 0x{code:08X} params=(0x{:016X}, 0x{:016X}, 0x{:016X}, 0x{:016X})",
        parameters[0], parameters[1], parameters[2], parameters[3]
    );
    if let Some(name) = faulting {
        detail.push_str(&format!("; faulting driver {name}"));
    }
    signal.detail = detail;
    signal
}

fn filetime_to_local(value: i64) -> Option<DateTime<Local>> {
    let ticks = u64::try_from(value).ok()?;
    let seconds = ticks / 10_000_000;
    let nanos = ((ticks % 10_000_000) * 100) as u32;
    let unix = seconds.checked_sub(11_644_473_600)?;
    DateTime::<Utc>::from_timestamp(i64::try_from(unix).ok()?, nanos)
        .map(|utc| utc.with_timezone(&Local))
}

fn access_denied_signal(time: DateTime<Local>) -> Signal {
    let mut signal = Signal::new("dmp", time);
    signal.provider = "Minidump".to_owned();
    signal
        .fields
        .insert("Kind".to_owned(), "access_denied".to_owned());
    signal.detail = "Access denied reading Windows Minidump — copy the .dmp file to Desktop first to inspect without admin rights".to_owned();
    signal
}

fn unsupported_kernel_signal(time: DateTime<Local>, detail: &str) -> Signal {
    let mut signal = Signal::new("dmp", time);
    signal.provider = "Minidump".to_owned();
    signal
        .fields
        .insert("Kind".to_owned(), "kernel_unsupported".to_owned());
    signal.detail = detail.to_owned();
    signal
}

/// Windows time_t in the dump header; zero/absent falls back to file mtime.
/// MiscInfo only records process creation, so it is not used as crash time.
fn dump_time(stamp: u32) -> Option<DateTime<Local>> {
    if stamp == 0 {
        return None;
    }
    DateTime::<Utc>::from_timestamp(stamp as i64, 0).map(|utc| utc.with_timezone(&Local))
}

fn module_for_address(modules: &MinidumpModuleList, address: u64) -> Option<&MinidumpModule> {
    modules.iter().find(|module| {
        let base = module.base_address();
        let end = base.saturating_add(module.size());
        address >= base && address < end
    })
}

fn module_basename(name: &str) -> String {
    crate::sources::evt::sanitize_invisible(name.rsplit(['\\', '/']).next().unwrap_or(name))
}

/// Process name for the shared Event 1000 headline. Windows LocalDumps uses
/// `<process>.exe.<pid>.dmp`; otherwise the first `.exe` module is the app.
fn process_name(path: &Path, modules: Option<&MinidumpModuleList>) -> Option<String> {
    process_name_from_filename(path).or_else(|| {
        modules?.iter().find_map(|module| {
            let name = module_basename(&module.name);
            name.to_ascii_lowercase().ends_with(".exe").then_some(name)
        })
    })
}

fn process_name_from_filename(path: &Path) -> Option<String> {
    let name = path.file_name()?.to_string_lossy();
    let lower = name.to_ascii_lowercase();
    let stem = if lower.ends_with(".dmp") {
        &name[..name.len() - ".dmp".len()]
    } else {
        &name[..]
    };
    let stem_lower = stem.to_ascii_lowercase();
    if let Some(pos) = stem_lower.find(".exe.") {
        return Some(crate::sources::evt::sanitize_invisible(
            &stem[..pos + ".exe".len()],
        ));
    }
    stem_lower
        .ends_with(".exe")
        .then(|| crate::sources::evt::sanitize_invisible(stem))
}

fn is_gpu_module(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    GPU_MODULE_MARKERS
        .iter()
        .any(|marker| lower.contains(marker))
}

#[cfg(test)]
mod tests {
    use super::*;

    const HEADER_SIZE: usize = 32;
    const DIRECTORY_ENTRY: usize = 12;
    const EXCEPTION_OFFSET: usize = HEADER_SIZE + 2 * DIRECTORY_ENTRY;
    const EXCEPTION_SIZE: usize = 168;
    const MODULE_LIST_OFFSET: usize = EXCEPTION_OFFSET + EXCEPTION_SIZE;
    const MODULE_SIZE: usize = 108;
    const MODULE_LIST_SIZE: usize = 4 + 2 * MODULE_SIZE;
    const NAME1_OFFSET: usize = MODULE_LIST_OFFSET + MODULE_LIST_SIZE;

    const EXCEPTION_CODE: u32 = 0xC000_0005;
    const CRASH_ADDRESS: u64 = 0x1000_1234;
    const DUMP_TIMESTAMP: u32 = 1_765_000_000;

    fn push_u32(out: &mut Vec<u8>, value: u32) {
        out.extend_from_slice(&value.to_le_bytes());
    }

    fn push_u64(out: &mut Vec<u8>, value: u64) {
        out.extend_from_slice(&value.to_le_bytes());
    }

    fn push_utf16_string(out: &mut Vec<u8>, value: &str) {
        let units: Vec<u16> = value.encode_utf16().collect();
        push_u32(out, (units.len() * 2) as u32);
        for unit in units {
            out.extend_from_slice(&unit.to_le_bytes());
        }
        out.extend_from_slice(&0u16.to_le_bytes());
    }

    fn push_module(out: &mut Vec<u8>, base: u64, size: u32, name_rva: u32) {
        push_u64(out, base);
        push_u32(out, size);
        push_u32(out, 0); // checksum
        push_u32(out, 0); // PE timestamp
        push_u32(out, name_rva);
        out.extend_from_slice(&[0u8; 52]); // VS_FIXEDFILEINFO
        push_u32(out, 0);
        push_u32(out, 0); // CV record
        push_u32(out, 0);
        push_u32(out, 0); // misc record
        out.extend_from_slice(&[0u8; 8]); // reserved0
        out.extend_from_slice(&[0u8; 8]); // reserved1
    }

    /// Minimal little-endian MDMP: header + directory + exception stream +
    /// module list (game module and one System32 module) + UTF-16 names.
    fn synthetic_mdmp() -> Vec<u8> {
        let game_module = r"C:\Games\Game\Game.dll";
        let system_module = r"C:\Windows\System32\kernel32.dll";
        let game_name_size = 4 + game_module.encode_utf16().count() * 2 + 2;
        let system_name_offset = NAME1_OFFSET + game_name_size;

        let mut out = Vec::new();
        push_u32(&mut out, 0x504D_444D); // MDMP
        push_u32(&mut out, 0x0000_A793); // MINIDUMP_VERSION
        push_u32(&mut out, 2); // stream count
        push_u32(&mut out, HEADER_SIZE as u32);
        push_u32(&mut out, 0); // checksum
        push_u32(&mut out, DUMP_TIMESTAMP);
        push_u64(&mut out, 0); // flags

        // ExceptionStream (6), then ModuleListStream (4).
        push_u32(&mut out, 6);
        push_u32(&mut out, EXCEPTION_SIZE as u32);
        push_u32(&mut out, EXCEPTION_OFFSET as u32);
        push_u32(&mut out, 4);
        push_u32(&mut out, MODULE_LIST_SIZE as u32);
        push_u32(&mut out, MODULE_LIST_OFFSET as u32);

        push_u32(&mut out, 1); // thread id
        push_u32(&mut out, 0); // alignment
        push_u32(&mut out, EXCEPTION_CODE);
        push_u32(&mut out, 0); // exception flags
        push_u64(&mut out, 0); // nested exception
        push_u64(&mut out, CRASH_ADDRESS);
        push_u32(&mut out, 2); // parameter count
        push_u32(&mut out, 0); // alignment
        for _ in 0..15 {
            push_u64(&mut out, 0);
        }
        push_u32(&mut out, 0);
        push_u32(&mut out, 0); // thread context descriptor

        push_u32(&mut out, 2); // module count
        push_module(&mut out, 0x1000_0000, 0x1_0000, NAME1_OFFSET as u32);
        push_module(&mut out, 0x2000_0000, 0x2_0000, system_name_offset as u32);

        push_utf16_string(&mut out, game_module);
        push_utf16_string(&mut out, system_module);
        out
    }

    fn unique_temp_path(name: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .expect("system clock")
            .as_nanos();
        std::env::temp_dir().join(format!(
            "framefault-dmp-{}-{nanos}-{name}",
            std::process::id()
        ))
    }

    fn unique_exe_dump_path() -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .expect("system clock")
            .as_nanos();
        std::env::temp_dir().join(format!("Game.exe.{nanos}.dmp"))
    }

    #[test]
    fn synthetic_user_mode_minidump_is_parsed() {
        let path = unique_exe_dump_path();
        fs::write(&path, synthetic_mdmp()).expect("write synthetic minidump");

        let signal = parse_dump(&path, true).expect("user-mode dump");
        let _ = fs::remove_file(&path);

        assert_eq!(signal.source, "dmp");
        assert_eq!(signal.provider, "Game.dll");
        assert_eq!(signal.get("AppName"), Some("Game.exe"));
        assert_eq!(signal.get("ExceptionCode"), Some("0xC0000005"));
        assert_eq!(signal.get("FaultingModule"), Some("Game.dll"));
        assert_eq!(signal.loaded_modules, vec![r"C:\Games\Game\Game.dll"]);
        assert!(signal.detail.contains("0xC0000005"));
        assert!(signal.detail.contains("Game.dll"));

        let expected = DateTime::<Utc>::from_timestamp(DUMP_TIMESTAMP as i64, 0)
            .expect("fixture timestamp")
            .with_timezone(&Local);
        assert_eq!(signal.t, expected);

        let ruleset = crate::rules::load();
        let crash_rule = ruleset
            .rules
            .iter()
            .find(|rule| rule.id == "dmp_crash")
            .expect("dmp_crash rule missing");
        assert!(crash_rule.matches(&signal));
    }

    const TRIAGE_OFFSET: usize = 0x2000;
    const TRIAGE_CONTEXT_OFFSET: usize = 0x2100;
    const TRIAGE_DRIVER_OFFSET: usize = 0x2300;
    const TRIAGE_STRING_POOL: usize = 0x2400;
    const TRIAGE_DRIVER_BASE: u64 = 0xFFFF_F805_1234_0000;
    const TRIAGE_BUGCHECK: u32 = 0x116;

    fn write_kernel_u32(out: &mut [u8], offset: usize, value: u32) {
        out[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
    }

    fn write_kernel_u64(out: &mut [u8], offset: usize, value: u64) {
        out[offset..offset + 8].copy_from_slice(&value.to_le_bytes());
    }

    /// Minimal 64-bit PAGEDU64 **Triage** dump: DUMP_HEADER64, a triage header
    /// pointing at a context record, one driver entry, and a UTF-16 name pool.
    fn synthetic_triage() -> Vec<u8> {
        let name = "nvlddmkm.sys";
        let units: Vec<u16> = name.encode_utf16().collect();
        let mut out = vec![0u8; TRIAGE_STRING_POOL + 4 + units.len() * 2 + 2];

        out[..8].copy_from_slice(b"PAGEDU64");
        out[4..8].copy_from_slice(b"DU64");
        write_kernel_u32(&mut out, 0x38, TRIAGE_BUGCHECK);
        write_kernel_u64(&mut out, 0x40, 0);
        write_kernel_u64(&mut out, 0x48, 0);
        write_kernel_u64(&mut out, 0x50, 0);
        write_kernel_u64(&mut out, 0x58, 0);
        write_kernel_u32(&mut out, 0x30, IMAGE_FILE_MACHINE_AMD64);
        // DumpType 4 == Triage; SystemTime stays 0 so the file mtime is used.
        write_kernel_u32(&mut out, 0xf98, 4);

        write_kernel_u32(&mut out, TRIAGE_OFFSET + 0x0c, TRIAGE_CONTEXT_OFFSET as u32);
        write_kernel_u32(&mut out, TRIAGE_OFFSET + 0x30, TRIAGE_DRIVER_OFFSET as u32);
        write_kernel_u32(&mut out, TRIAGE_OFFSET + 0x34, 1);
        write_kernel_u32(&mut out, TRIAGE_OFFSET + 0x38, TRIAGE_STRING_POOL as u32);
        let pool_size = out.len() - TRIAGE_STRING_POOL;
        write_kernel_u32(&mut out, TRIAGE_OFFSET + 0x3c, pool_size as u32);

        let rip = TRIAGE_DRIVER_BASE + 0x1234;
        write_kernel_u64(&mut out, TRIAGE_CONTEXT_OFFSET + 0xf8, rip);

        write_kernel_u32(&mut out, TRIAGE_DRIVER_OFFSET, TRIAGE_STRING_POOL as u32);
        write_kernel_u64(&mut out, TRIAGE_DRIVER_OFFSET + 0x38, TRIAGE_DRIVER_BASE);
        write_kernel_u32(&mut out, TRIAGE_DRIVER_OFFSET + 0x48, 0x2_0000);

        write_kernel_u32(&mut out, TRIAGE_STRING_POOL, units.len() as u32);
        for (index, unit) in units.iter().enumerate() {
            let start = TRIAGE_STRING_POOL + 4 + index * 2;
            out[start..start + 2].copy_from_slice(&unit.to_le_bytes());
        }
        out
    }

    #[test]
    fn kernel_pagedu64_is_skipped_automatically_and_reported_safely_on_drop() {
        let path = unique_temp_path("kernel.dmp");
        fs::write(&path, b"PAGEDU64\x00\x00\x00\x00kernel payload").expect("write kernel fixture");

        assert!(
            parse_dump(&path, false).is_none(),
            "automatic scans must skip kernel dumps safely"
        );
        let explicit = parse_dump(&path, true).expect("explicit drop gets an Info signal");
        let signals = scan(&path);
        let _ = fs::remove_file(&path);

        assert_eq!(explicit.get("Kind"), Some("kernel_unsupported"));
        assert!(explicit.detail.contains("incomplete"));
        assert_eq!(signals.len(), 1);
        assert_eq!(signals[0].get("Kind"), Some("kernel_unsupported"));

        let ruleset = crate::rules::load();
        let crash_rule = ruleset
            .rules
            .iter()
            .find(|rule| rule.id == "dmp_crash")
            .expect("dmp_crash rule missing");
        let kernel_rule = ruleset
            .rules
            .iter()
            .find(|rule| rule.id == "dmp_kernel_unsupported")
            .expect("dmp_kernel_unsupported rule missing");
        assert!(!crash_rule.matches(&explicit));
        assert!(kernel_rule.matches(&explicit));
    }

    #[test]
    fn synthetic_triage_dump_is_parsed_without_admin_rights() {
        let path = unique_temp_path("triage.dmp");
        fs::write(&path, synthetic_triage()).expect("write triage fixture");

        assert!(
            parse_dump(&path, false).is_none(),
            "automatic scans must never pick up kernel dumps"
        );
        let signal = parse_dump(&path, true).expect("explicit triage dump");
        let _ = fs::remove_file(&path);

        assert_eq!(signal.get("Kind"), Some("kernel_bsod"));
        assert_eq!(signal.get("DumpType"), Some("Triage"));
        assert_eq!(signal.get("BugcheckCode"), Some("0x00000116"));
        assert_eq!(signal.get("FaultingModule"), Some("nvlddmkm.sys"));
        assert_eq!(signal.provider, "nvlddmkm.sys");
        assert!(signal.detail.contains("BSOD 0x00000116"));

        let ruleset = crate::rules::load();
        let bsod_rule = ruleset
            .rules
            .iter()
            .find(|rule| rule.id == "kernel_dmp_bsod")
            .expect("kernel_dmp_bsod rule missing");
        let crash_rule = ruleset
            .rules
            .iter()
            .find(|rule| rule.id == "dmp_crash")
            .expect("dmp_crash rule missing");
        assert!(bsod_rule.matches(&signal));
        assert!(!crash_rule.matches(&signal));

        let headline = bsod_rule.verdict_for(&signal);
        assert!(headline.contains("nvlddmkm.sys"), "headline: {headline}");
        assert!(headline.contains("0x00000116"), "headline: {headline}");
    }

    #[test]
    fn truncated_string_pool_never_yields_a_garbage_driver_name() {
        // The driver entry points into the string pool, but the declared pool
        // ends before the UTF-16 name does. Borrowing the bytes that follow the
        // pool would leak the driver list into the displayed faulting driver.
        let mut fixture = synthetic_triage();
        write_kernel_u32(&mut fixture, TRIAGE_OFFSET + 0x3c, 8);
        write_kernel_u32(&mut fixture, TRIAGE_STRING_POOL, 100);

        let path = unique_temp_path("truncated-pool.dmp");
        fs::write(&path, fixture).expect("write truncated triage fixture");
        let signal = parse_dump(&path, true).expect("explicit triage dump");
        let _ = fs::remove_file(&path);

        assert_eq!(signal.get("Kind"), Some("kernel_bsod"));
        assert_eq!(signal.get("DumpType"), Some("Triage"));
        assert_eq!(signal.get("BugcheckCode"), Some("0x00000116"));
        assert_eq!(signal.get("FaultingModule"), None);
        assert!(
            !signal.detail.contains("nvlddmkm.sys"),
            "out-of-pool bytes were reported as a driver: {}",
            signal.detail
        );
    }
}
