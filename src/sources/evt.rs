use chrono::{DateTime, Local, NaiveDateTime, TimeZone};

use crate::model::Signal;

/// Application-channel events that anchor an app crash or hang. Scoped by
/// provider so an unrelated event with the same ID (e.g. Winlogon 1002) never
/// enters the scan.
const APPLICATION_FILTER: &str = "(Provider[@Name='Application Error'] and EventID=1000) \
     or (Provider[@Name='Application Hang'] and EventID=1002)";

/// System-channel crash, GPU, storage and unexpected-shutdown events. IDs that
/// are ambiguous are scoped to the provider that actually owns them.
const SYSTEM_FILTER: &str = concat!(
    "EventID=1001 or EventID=41 or EventID=2004 or EventID=4101 ",
    "or (Provider[@Name='EventLog'] and EventID=6008) ",
    "or (Provider[@Name='Microsoft-Windows-WHEA-Logger'] ",
    "and (EventID=17 or EventID=18 or EventID=19)) ",
    "or (Provider[@Name='nvlddmkm'] and (EventID=153 or EventID=13 or EventID=14)) ",
    "or ((Provider[@Name='amdkmdag'] or Provider[@Name='amdwddmg'] ",
    "or Provider[@Name='amdkmdap'] or Provider[@Name='igfxn'] ",
    "or Provider[@Name='igdkmdn64'] or Provider[@Name='igdkmd64'] ",
    "or Provider[@Name='igfx'] or Provider[@Name='igdlh64']) ",
    "and (EventID=153 or EventID=4101)) ",
    "or ((Provider[@Name='disk'] or Provider[@Name='stornvme'] ",
    "or Provider[@Name='storahci'] or Provider[@Name='iaStorAC'] ",
    "or Provider[@Name='iaStorV'] or Provider[@Name='nvme']) ",
    "and (EventID=7 or EventID=11 or EventID=51 or EventID=129 or EventID=153))"
);

fn application_xpath() -> String {
    format!("*[System[{APPLICATION_FILTER}]]")
}

fn system_xpath() -> String {
    format!("*[System[{SYSTEM_FILTER}]]")
}

/// Combined query for an exported `.evtx` file, which is not tied to one
/// channel name. It keeps only the same provider-scoped events, so Wininit,
/// Kernel-General and Winlogon noise never reaches the file scan.
#[cfg(feature = "evtx")]
fn combined_xpath() -> String {
    format!("*[System[({APPLICATION_FILTER}) or ({SYSTEM_FILTER})]]")
}

/// Shortens detail at a word boundary, so Raw Proof and reports never end
/// with half tokens like `F…` or `0…`.
pub const DETAIL_LIMIT: usize = 512;

/// Cap per Event Log channel. A noisy service in Application must not push
/// the System events (TDR, WHEA, BugCheck) out of the scan.
const EVENT_LIMIT: usize = 300;

pub fn excerpt(text: &str, max: usize) -> String {
    let flat: String = text.split_whitespace().collect::<Vec<_>>().join(" ");
    if flat.chars().count() <= max {
        return flat;
    }
    let mut head: String = flat.chars().take(max).collect();
    if let Some(boundary) = head.rfind(' ') {
        head.truncate(boundary);
    }
    format!("{head}…")
}

#[cfg(windows)]
pub fn read_recent() -> Vec<Signal> {
    use windows::core::{HSTRING, PCWSTR};
    use windows::Win32::System::EventLog::{
        EvtClose, EvtNext, EvtQuery, EvtQueryChannelPath, EvtQueryReverseDirection, EVT_HANDLE,
    };

    let mut out = Vec::new();
    for channel in ["System", "Application"] {
        let xpath = match channel {
            "System" => system_xpath(),
            _ => application_xpath(),
        };
        let query = HSTRING::from(xpath.as_str());
        let channel_name = HSTRING::from(channel);
        let mut per_channel = Vec::new();
        unsafe {
            let handle = match EvtQuery(
                None,
                PCWSTR(channel_name.as_ptr()),
                PCWSTR(query.as_ptr()),
                EvtQueryChannelPath.0 | EvtQueryReverseDirection.0,
            ) {
                Ok(handle) => handle,
                Err(_) => continue,
            };

            let mut batch = [0isize; 64];
            let mut returned = 0u32;
            'events: loop {
                if EvtNext(handle, &mut batch, 0, 0, &mut returned).is_err() {
                    break 'events;
                }
                if returned == 0 {
                    break 'events;
                }
                for (index, event) in batch.iter().take(returned as usize).enumerate() {
                    if let Some(xml) = render_xml(EVT_HANDLE(*event)) {
                        per_channel.extend(parse_xml(&xml, channel));
                    }
                    let _ = EvtClose(EVT_HANDLE(*event));
                    if per_channel.len() >= EVENT_LIMIT {
                        // EvtNext returned a whole batch: close the handles we
                        // never got to before leaving the loop.
                        for pending in batch
                            .iter()
                            .skip(index + 1)
                            .take(returned as usize - index - 1)
                        {
                            let _ = EvtClose(EVT_HANDLE(*pending));
                        }
                        break 'events;
                    }
                }
            }
            let _ = EvtClose(handle);
        }
        out.extend(per_channel.into_iter().take(EVENT_LIMIT));
    }
    out
}

#[cfg(not(windows))]
pub fn read_recent() -> Vec<Signal> {
    Vec::new()
}

/// Event XML stores `2026-11-15T12:58:17.2999703Z` in UTC; the header needs
/// the same Local time as the event list, not the raw UTC slice.
fn short_time(raw: &str) -> String {
    match parse_time(raw) {
        Some(time) => time.format("%Y-%m-%d %H:%M").to_string(),
        None => raw.to_owned(),
    }
}

/// Honest ring-buffer depth, read natively (forward direction = oldest first).
pub fn log_reach() -> String {
    #[cfg(windows)]
    {
        use windows::core::{HSTRING, PCWSTR};
        use windows::Win32::System::EventLog::{
            EvtClose, EvtNext, EvtQuery, EvtQueryChannelPath, EvtQueryForwardDirection, EVT_HANDLE,
        };

        // The whole channel, no crash-ID filter: this is the real ring-buffer
        // depth, not the oldest matching crash event.
        let query = HSTRING::from("*");
        let mut parts = Vec::new();
        for channel in ["System", "Application"] {
            let name = HSTRING::from(channel);
            unsafe {
                let handle = match EvtQuery(
                    None,
                    PCWSTR(name.as_ptr()),
                    PCWSTR(query.as_ptr()),
                    EvtQueryChannelPath.0 | EvtQueryForwardDirection.0,
                ) {
                    Ok(handle) => handle,
                    Err(_) => {
                        parts.push(format!("{channel} -> unavailable"));
                        continue;
                    }
                };
                let mut batch = [0isize; 1];
                let mut returned = 0u32;
                let mut line = format!("{channel} -> unavailable");
                if EvtNext(handle, &mut batch, 0, 0, &mut returned).is_ok() && returned == 1 {
                    if let Some(xml) = render_xml(EVT_HANDLE(batch[0])) {
                        if let Some(time) = attribute(&xml, "<TimeCreated ", "SystemTime=") {
                            line = format!("{channel} -> {}", short_time(&time));
                        }
                    }
                    let _ = EvtClose(EVT_HANDLE(batch[0]));
                }
                let _ = EvtClose(handle);
                parts.push(line);
            }
        }
        parts.join(" | ")
    }
    #[cfg(not(windows))]
    {
        "unavailable".to_owned()
    }
}

#[cfg(windows)]
unsafe fn render_xml(event: windows::Win32::System::EventLog::EVT_HANDLE) -> Option<String> {
    use windows::Win32::System::EventLog::{EvtRender, EvtRenderEventXml};

    let mut used = 0u32;
    let mut count = 0u32;
    // Render directly into a generous buffer. The two-call ""size probe"" was
    // unreliable for the oldest-record query and produced ""unavailable"".
    let mut buffer = vec![0u8; 131_072];
    for _ in 0..3 {
        match EvtRender(
            None,
            event,
            EvtRenderEventXml.0,
            buffer.len() as u32,
            Some(buffer.as_mut_ptr() as *mut core::ffi::c_void),
            &mut used,
            &mut count,
        ) {
            Ok(()) => {
                buffer.truncate(used as usize);
                let units: Vec<u16> = buffer
                    .as_chunks::<2>()
                    .0
                    .iter()
                    .map(|c| u16::from_le_bytes([c[0], c[1]]))
                    .collect();
                return Some(String::from_utf16_lossy(&units));
            }
            // ERROR_INSUFFICIENT_BUFFER (122): `used` is the required size.
            // Grow the buffer and render again instead of dropping the event.
            Err(error) if (error.code().0 as u32) & 0xFFFF == 122 => {
                if used == 0 {
                    return None;
                }
                buffer = vec![0u8; used as usize];
            }
            Err(_) => return None,
        }
    }
    None
}

#[cfg(feature = "evtx")]
fn wevtutil_path() -> std::path::PathBuf {
    let windows_dir = std::env::var_os("SystemRoot")
        .or_else(|| std::env::var_os("WINDIR"))
        .map(std::path::PathBuf::from)
        .filter(|path| !path.as_os_str().is_empty())
        .unwrap_or_else(|| std::path::PathBuf::from(r"C:\Windows"));
    windows_dir.join("System32").join("wevtutil.exe")
}

#[cfg(feature = "evtx")]
pub fn scan_evtx(path: &std::path::Path) -> Vec<Signal> {
    use std::io::Read;
    use std::process::{Command, Stdio};
    use std::time::{Duration, Instant};

    /// A stuck wevtutil must not leave the scan thread blocked forever.
    const WEVTUTIL_TIMEOUT: Duration = Duration::from_secs(10);

    // Optional fallback: exported .evtx files are read through wevtutil /lf:true.
    let xpath = combined_xpath();
    let query = format!("/q:{xpath}");
    let mut command = Command::new(wevtutil_path());
    command
        .args([
            "qe",
            "/lf:true",
            &path.to_string_lossy(),
            "/c:300",
            "/rd:true",
            "/f:xml",
            query.as_str(),
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        command.creation_flags(0x0800_0000);
    }

    let Ok(mut child) = command.spawn() else {
        return Vec::new();
    };
    let (Some(stdout), Some(stderr)) = (child.stdout.take(), child.stderr.take()) else {
        let _ = child.kill();
        let _ = child.wait();
        return Vec::new();
    };
    // Drain both pipes while the process runs, otherwise a full pipe can
    // deadlock the child before it exits.
    let stdout_reader = std::thread::spawn(move || {
        let mut reader = stdout;
        let mut buffer = Vec::new();
        let _ = reader.read_to_end(&mut buffer);
        buffer
    });
    let stderr_reader = std::thread::spawn(move || {
        let mut reader = stderr;
        let mut buffer = Vec::new();
        let _ = reader.read_to_end(&mut buffer);
        buffer
    });

    let deadline = Instant::now() + WEVTUTIL_TIMEOUT;
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break Some(status),
            Ok(None) if Instant::now() < deadline => {
                std::thread::sleep(Duration::from_millis(20));
            }
            Ok(None) => {
                let _ = child.kill();
                break child.wait().ok();
            }
            Err(_) => {
                let _ = child.kill();
                break child.wait().ok();
            }
        }
    };

    let stdout = stdout_reader.join().unwrap_or_default();
    let _ = stderr_reader.join();
    match status {
        Some(status) if status.success() => parse_xml(&String::from_utf8_lossy(&stdout), "evtx"),
        _ => Vec::new(),
    }
}

/// Index of the tag-closing '>', ignoring '>' inside quoted attribute values.
fn find_tag_end(text: &str) -> Option<usize> {
    let mut quote: Option<char> = None;
    for (index, ch) in text.char_indices() {
        match quote {
            Some(q) if ch == q => quote = None,
            Some(_) => {}
            None if ch == '"' || ch == '\'' => quote = Some(ch),
            None if ch == '>' => return Some(index),
            None => {}
        }
    }
    None
}

/// Decode the predefined XML entities and numeric character references once.
/// Malformed references stay verbatim so one bad value cannot drop an event.
fn unescape_xml(value: &str) -> String {
    quick_xml::escape::unescape(value)
        .map(|decoded| decoded.into_owned())
        .unwrap_or_else(|_| value.to_owned())
}

fn attribute(xml: &str, start: &str, key: &str) -> Option<String> {
    let from = xml.find(start)? + start.len();
    let rest = &xml[from..];
    // Never read past this tag's '>': an unnamed <Data> must not borrow the
    // Name= attribute of the following tag. A raw '>' inside quotes is legal
    // XML and must not end the tag early.
    let tag_end = find_tag_end(rest)?;
    let segment = &rest[..tag_end];
    let value_start = segment.find(key)? + key.len();
    let rest = &segment[value_start..];
    let quote = rest.chars().next()?;
    if quote != '"' && quote != '\'' {
        return None;
    }
    let end = rest[1..].find(quote)? + 1;
    Some(sanitize_invisible(&unescape_xml(&rest[1..end])))
}

fn tag_value(xml: &str, tag: &str) -> Option<String> {
    let from = xml.find(tag)? + tag.len();
    let rest = &xml[from..];
    let gt = find_tag_end(rest)? + 1;
    let end = rest[gt..].find("</")? + gt;
    Some(sanitize_invisible(&unescape_xml(rest[gt..end].trim())))
}

/// Remove bidi/zero-width formatting characters that Windows event providers
/// sometimes embed in message text. They are invisible in the UI, can flip the
/// visual order of a verdict, and break link/field comparisons.
pub fn sanitize_invisible(text: &str) -> String {
    text.chars()
        .filter(|ch| {
            !matches!(
                *ch,
                '\u{00AD}'
                    | '\u{061C}'
                    | '\u{180E}'
                    | '\u{200B}'..='\u{200F}'
                    | '\u{FEFF}'
                    | '\u{202A}'..='\u{202E}'
                    | '\u{2060}'..='\u{2064}'
                    | '\u{2066}'..='\u{2069}'
            )
        })
        .collect()
}

fn parse_xml(text: &str, channel: &str) -> Vec<Signal> {
    let mut signals = Vec::new();
    let positions: Vec<usize> = text.match_indices("<Event ").map(|(i, _)| i).collect();

    for (index, start) in positions.iter().enumerate() {
        let end = positions.get(index + 1).copied().unwrap_or(text.len());
        let chunk = &text[*start..end];

        let provider =
            attribute(chunk, "<Provider ", "Name=").unwrap_or_else(|| "Unknown".to_owned());
        let event_id = tag_value(chunk, "<EventID")
            .and_then(|value| value.trim_start_matches('>').parse::<u16>().ok());
        // A missing or malformed TimeCreated must not create a fake "now"
        // anchor: drop the event instead.
        let Some(time) =
            attribute(chunk, "<TimeCreated ", "SystemTime=").and_then(|value| parse_time(&value))
        else {
            continue;
        };

        // Exported .evtx events carry their real channel in <Channel>; the
        // generic scan_evtx name "evtx" must never reach Rule::matches.
        let event_channel = tag_value(chunk, "<Channel")
            .map(|value| value.trim().to_owned())
            .filter(|value| !value.is_empty())
            .unwrap_or_else(|| channel.to_owned());

        let mut signal = Signal::new("eventlog", time);
        signal.provider = provider;
        signal.event_id = event_id;
        signal.fields.insert("channel".to_owned(), event_channel);

        let mut detail = String::new();
        for (data_index, (offset, _)) in chunk.match_indices("<Data").enumerate() {
            let rest = &chunk[offset..];
            let Some(gt) = find_tag_end(rest) else {
                continue;
            };
            // <Data Name="A" /> is empty and self-closing; never search for a
            // </Data> belonging to the following element.
            if rest[..gt].trim_end().ends_with('/') {
                continue;
            }
            let Some(close) = rest[gt + 1..].find("</Data>") else {
                continue;
            };
            let value = sanitize_invisible(&unescape_xml(rest[gt + 1..gt + 1 + close].trim()));
            if value.is_empty() {
                continue;
            }
            let name = attribute(rest, "<Data", "Name=");
            match name {
                Some(name) => {
                    detail.push_str(&format!("{name}={value}\n"));
                    signal.fields.insert(name, value);
                }
                None => detail.push_str(&format!("Data[{}]={}\n", data_index, value)),
            }
        }
        if detail.is_empty() {
            detail = tag_value(chunk, "<EventData>").unwrap_or_default();
        }
        signal.detail = detail;
        signals.push(signal);
    }
    signals
}

/// Kept as a text fallback for fixtures and older captured logs.
pub fn parse_text(text: &str, channel: &str) -> Vec<Signal> {
    let mut signals = Vec::new();
    let mut current: Option<Builder> = None;
    for raw in text.lines() {
        let line = raw.trim();
        if line.starts_with("Event[") {
            if let Some(builder) = current.take() {
                if let Some(signal) = builder.finish() {
                    signals.push(signal);
                }
            }
            current = Some(Builder::new(channel));
            continue;
        }
        if let Some(builder) = current.as_mut() {
            builder.push_line(line);
        }
    }
    if let Some(builder) = current {
        if let Some(signal) = builder.finish() {
            signals.push(signal);
        }
    }
    signals
}

struct Builder {
    signal: Signal,
    time: Option<DateTime<Local>>,
    provider: String,
    event_id: Option<u16>,
    detail: String,
    channel: String,
}

impl Builder {
    fn new(channel: &str) -> Self {
        Self {
            signal: Signal::new("eventlog", Local::now()),
            time: None,
            provider: String::new(),
            event_id: None,
            detail: String::new(),
            channel: channel.to_owned(),
        }
    }

    fn push_line(&mut self, line: &str) {
        let line = sanitize_invisible(line);
        self.detail.push_str(&line);
        self.detail.push('\n');
        if let Some(value) = line.strip_prefix("Source:") {
            self.provider = value.trim().to_owned();
        } else if let Some(value) = line.strip_prefix("Event ID:") {
            self.event_id = value.trim().parse::<u16>().ok();
        } else if let Some(value) = line.strip_prefix("Date:") {
            self.time = parse_time(value.trim());
        }
    }

    fn finish(mut self) -> Option<Signal> {
        self.signal.t = self.time?;
        self.signal.provider = self.provider;
        self.signal.event_id = self.event_id;
        self.signal.detail = self.detail;
        self.signal
            .fields
            .insert("channel".to_owned(), self.channel);
        Some(self.signal)
    }
}

fn parse_time(value: &str) -> Option<DateTime<Local>> {
    let value = value.trim();
    // Event XML stores UTC (`...Z`); an offset is also valid RFC3339.
    if let Ok(parsed) = DateTime::parse_from_rfc3339(value) {
        return Some(parsed.with_timezone(&Local));
    }
    // Older/captured text logs may omit the timezone; treat those as local.
    let naive = NaiveDateTime::parse_from_str(value, "%Y-%m-%dT%H:%M:%S%.f").ok()?;
    Local.from_local_datetime(&naive).single()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn excerpt_cuts_on_a_word_boundary() {
        let text = "one two three four five six seven eight nine ten";
        assert_eq!(excerpt(text, 20), "one two three four…");
        assert_eq!(excerpt("short detail", 40), "short detail");
    }

    #[test]
    fn unnamed_data_does_not_borrow_the_next_data_name() {
        let xml = r#"<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
<System>
<Provider Name="Application Error" />
<EventID>1000</EventID>
<TimeCreated SystemTime="2026-11-20T10:11:12.0000000Z" />
</System>
<EventData>
<Data>Unexpected</Data>
<Data Name="ExceptionCode">e06d7363</Data>
</EventData>
</Event>"#;
        let signals = parse_xml(xml, "Application");
        assert_eq!(signals.len(), 1);
        let signal = &signals[0];
        assert!(
            signal.detail.contains("Data[0]=Unexpected"),
            "detail: {}",
            signal.detail
        );
        assert!(
            !signal.detail.contains("ExceptionCode=Unexpected"),
            "Name leaked backwards: {}",
            signal.detail
        );
        assert_eq!(signal.get("ExceptionCode"), Some("e06d7363"));
    }

    #[test]
    fn greater_than_inside_quoted_attributes_is_not_a_tag_end() {
        let xml = r#"<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
<System>
<Provider Name="Game > Test" />
<EventID>1000</EventID>
<TimeCreated SystemTime="2026-11-20T10:11:12.0000000Z" />
</System>
<EventData>
<Data Name="Side > Info">value</Data>
</EventData>
</Event>"#;
        let signals = parse_xml(xml, "Application");
        assert_eq!(signals.len(), 1);
        let signal = &signals[0];
        assert_eq!(
            signal.provider, "Game > Test",
            "provider: {}",
            signal.provider
        );
        assert_eq!(signal.get("Side > Info"), Some("value"));
        assert!(
            signal.detail.contains("Side > Info=value"),
            "detail: {}",
            signal.detail
        );
    }

    #[test]
    fn utc_system_time_is_converted_to_local() {
        let xml = r#"<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
<System>
<Provider Name="TestProvider" />
<EventID>1000</EventID>
<TimeCreated SystemTime="2026-11-20T10:11:12.0000000Z" />
</System>
<EventData>
<Data Name="FaultingApplicationName">Game.exe</Data>
</EventData>
</Event>"#;
        let signals = parse_xml(xml, "Application");
        assert_eq!(signals.len(), 1);
        let expected = DateTime::parse_from_rfc3339("2026-11-20T10:11:12.0000000Z")
            .expect("fixture timestamp")
            .with_timezone(&Local);
        assert_eq!(
            signals[0].t, expected,
            "UTC SystemTime must be converted to Local, not treated as local"
        );
    }

    #[test]
    fn ring_buffer_time_is_rendered_in_local_time() {
        let raw = "2026-11-20T23:30:00.0000000Z";
        let local = parse_time(raw).expect("fixture timestamp");
        assert_eq!(
            short_time(raw),
            local.format("%Y-%m-%d %H:%M").to_string(),
            "log_reach must show Local time, not the raw UTC slice"
        );
        assert_eq!(short_time("not a timestamp"), "not a timestamp");
    }

    #[test]
    fn self_closing_data_does_not_swallow_the_next_field() {
        let xml = r#"<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
<System>
<Provider Name="TestProvider" />
<EventID>1000</EventID>
<TimeCreated SystemTime="2026-11-20T10:11:12.0000000Z" />
</System>
<EventData>
<Data Name="A" />
<Data Name="B">val</Data>
</EventData>
</Event>"#;
        let signals = parse_xml(xml, "Application");
        assert_eq!(signals.len(), 1);
        assert_eq!(signals[0].get("A"), None);
        assert_eq!(signals[0].get("B"), Some("val"));
        assert!(
            !signals[0].detail.contains("<Data"),
            "detail swallowed markup: {}",
            signals[0].detail
        );
    }

    #[test]
    fn event_id_attributes_may_contain_a_raw_greater_than() {
        let xml = r#"<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
<System>
<Provider Name="TestProvider" />
<EventID Qualifiers="a>b">4101</EventID>
<TimeCreated SystemTime="2026-11-20T10:11:12.0000000Z" />
</System>
<EventData />
</Event>"#;
        let signals = parse_xml(xml, "System");
        assert_eq!(signals.len(), 1);
        assert_eq!(signals[0].event_id, Some(4101));
    }

    #[test]
    fn event_without_a_time_created_is_skipped() {
        let xml = r#"<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
<System>
<Provider Name="TestProvider" />
<EventID>1000</EventID>
</System>
<EventData />
</Event>"#;
        assert!(parse_xml(xml, "Application").is_empty());
    }

    #[test]
    fn empty_xml_data_fields_are_not_written_to_detail() {
        let xml = r#"<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
<System>
<Provider Name="Application Error" />
<EventID>1000</EventID>
<TimeCreated SystemTime="2026-11-20T10:11:12.0000000Z" />
</System>
<EventData>
<Data Name="PackageFullName"></Data>
<Data Name="PackageRelativeAppId">   </Data>
<Data Name="FaultingApplicationName">Game.exe</Data>
<Data Name="ExceptionCode">e06d7363</Data>
</EventData>
</Event>"#;

        let signals = parse_xml(xml, "Application");
        assert_eq!(signals.len(), 1);
        let signal = &signals[0];
        assert!(
            !signal.detail.contains("PackageFullName="),
            "detail: {}",
            signal.detail
        );
        assert!(
            !signal.detail.contains("PackageRelativeAppId="),
            "detail: {}",
            signal.detail
        );
        assert!(!signal.fields.contains_key("PackageFullName"));
        assert!(signal.detail.contains("FaultingApplicationName=Game.exe"));
        assert_eq!(signal.get("ExceptionCode"), Some("e06d7363"));
    }

    #[test]
    fn application_hang_1002_fields_are_kept_for_the_correlator() {
        let xml = r#"<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
<System>
<Provider Name="Application Hang" />
<EventID>1002</EventID>
<TimeCreated SystemTime="2026-11-20T10:11:12.0000000Z" />
</System>
<EventData>
<Data Name="AppName">Game.exe</Data>
<Data Name="AppPath">C:\Games\Game\Game.exe</Data>
<Data Name="HangType">Cross-thread</Data>
</EventData>
</Event>"#;

        let signals = parse_xml(xml, "Application");
        assert_eq!(signals.len(), 1);
        let signal = &signals[0];
        assert_eq!(signal.provider, "Application Hang");
        assert_eq!(signal.event_id, Some(1002));
        assert_eq!(signal.get("AppName"), Some("Game.exe"));
        assert_eq!(signal.get("AppPath"), Some(r"C:\Games\Game\Game.exe"));
        assert_eq!(signal.get("HangType"), Some("Cross-thread"));
        assert!(
            signal.detail.contains("AppPath=C:\\Games\\Game\\Game.exe"),
            "detail: {}",
            signal.detail
        );
    }

    #[test]
    fn event_6008_invisible_marks_are_stripped_from_data() {
        let xml = "<Event xmlns=\"http://schemas.microsoft.com/win/2004/08/events/event\">\
             <System><Provider Name=\"EventLog\" /><EventID>6008</EventID>\
             <TimeCreated SystemTime=\"2026-11-30T10:00:00.0000000Z\" /></System>\
             <EventData><Data Name=\"param1\">unexpected\u{200E}\u{202E} shutdown\u{200B}\u{FEFF}</Data></EventData>\
             </Event>";
        let signals = parse_xml(xml, "System");
        assert_eq!(signals.len(), 1);
        let signal = &signals[0];
        assert_eq!(signal.event_id, Some(6008));
        assert_eq!(signal.get("param1"), Some("unexpected shutdown"));
        assert!(
            !signal.detail.chars().any(|ch| matches!(
                ch,
                '\u{200B}'..='\u{200F}'
                    | '\u{FEFF}'
                    | '\u{202A}'..='\u{202E}'
                    | '\u{2066}'..='\u{2069}'
            )),
            "invisible characters leaked: {:?}",
            signal.detail
        );
    }

    #[test]
    fn channel_queries_are_provider_scoped_and_noise_free() {
        let system = system_xpath();
        assert!(system.contains("Provider[@Name='stornvme']"));
        assert!(system.contains("Provider[@Name='nvlddmkm']"));
        assert!(system.contains("Provider[@Name='EventLog'] and EventID=6008"));

        let application = application_xpath();
        assert!(application.contains("Provider[@Name='Application Hang']"));
        assert!(application.contains("EventID=1002"));
        assert!(!application.contains("EventID=6008"));

        #[cfg(feature = "evtx")]
        {
            let combined = combined_xpath();
            assert!(combined.contains("Application Error"));
            assert!(combined.contains("iaStorAC"));
            for noise in ["Wininit", "Kernel-General", "Winlogon"] {
                assert!(
                    !combined.contains(noise),
                    "noise provider in XPath: {noise}"
                );
            }
        }
    }

    #[test]
    fn arabic_letter_mark_and_word_joiner_are_removed() {
        let dirty = "A\u{061C}B\u{2060}C\u{2061}\u{2062}\u{2063}\u{2064}D";
        assert_eq!(sanitize_invisible(dirty), "ABCD");
        assert!(!sanitize_invisible(dirty).chars().any(|ch| matches!(
            ch,
            '\u{00AD}'
                | '\u{061C}'
                | '\u{180E}'
                | '\u{200B}'..='\u{200F}'
                | '\u{FEFF}'
                | '\u{202A}'..='\u{202E}'
                | '\u{2060}'..='\u{2064}'
                | '\u{2066}'..='\u{2069}'
        )));
    }

    #[test]
    fn exported_evtx_event_uses_channel_from_xml() {
        let xml = r#"<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
<System>
<Provider Name="nvlddmkm" />
<EventID>153</EventID>
<TimeCreated SystemTime="2026-11-20T10:11:12.0000000Z" />
<Channel>System</Channel>
</System>
<EventData><Data Name="param1">GPUID</Data></EventData>
</Event>
<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
<System>
<Provider Name="Application Error" />
<EventID>1000</EventID>
<TimeCreated SystemTime="2026-11-20T10:11:12.0000000Z" />
<Channel>Application</Channel>
</System>
<EventData><Data Name="FaultingApplicationName">Game.exe</Data></EventData>
</Event>"#;

        let signals = parse_xml(xml, "evtx");
        assert_eq!(signals.len(), 2);
        assert_eq!(signals[0].get("channel"), Some("System"));
        assert_eq!(signals[1].get("channel"), Some("Application"));
    }

    #[test]
    fn xml_entities_are_decoded_in_attributes_and_data() {
        let xml = r#"<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
<System>
<Provider Name="R&amp;D Lab" />
<EventID>1000</EventID>
<TimeCreated SystemTime="2026-11-20T10:11:12.0000000Z" />
<Channel>Application</Channel>
</System>
<EventData>
<Data Name="FaultingApplicationName">R&amp;D.exe</Data>
<Data Name="Note">&lt;x&gt; &quot;y&quot; &apos;z&apos; &#65;</Data>
</EventData>
</Event>"#;

        let signals = parse_xml(xml, "Application");
        assert_eq!(signals.len(), 1);
        let signal = &signals[0];
        assert_eq!(signal.provider, "R&D Lab");
        assert_eq!(signal.get("FaultingApplicationName"), Some("R&D.exe"));
        assert_eq!(signal.get("Note"), Some("<x> \"y\" 'z' A"));
        assert!(
            signal.detail.contains("FaultingApplicationName=R&D.exe"),
            "detail: {}",
            signal.detail
        );
        assert!(
            !signal.detail.contains("&amp;"),
            "detail: {}",
            signal.detail
        );
    }

    #[test]
    fn invisible_marks_are_stripped_from_provider_names_and_data_names() {
        let xml = r#"<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
<System>
<Provider Name="Evil&#x202E;Provider" />
<EventID>1000</EventID>
<TimeCreated SystemTime="2026-11-20T10:11:12.0000000Z" />
<Channel>Application</Channel>
</System>
<EventData>
<Data Name="App&#x202E;Name">Game.exe</Data>
</EventData>
</Event>"#;

        let signals = parse_xml(xml, "Application");
        assert_eq!(signals.len(), 1);
        let signal = &signals[0];
        assert_eq!(signal.provider, "EvilProvider");
        assert_eq!(signal.get("AppName"), Some("Game.exe"));
        assert!(
            !signal.detail.chars().any(|ch| ch == '\u{202E}'),
            "detail: {}",
            signal.detail
        );
    }

    #[test]
    fn text_fallback_strips_invisible_marks_from_source_and_detail() {
        let text = "Event[0]\nSource: Evil\u{202E}Provider\nEvent ID: 1000\n\
                    Date: 2026-11-20T10:11:12.0000000Z\n\
                    Faulting application name: Game\u{200F}.exe\n";
        let signals = parse_text(text, "Application");
        assert_eq!(signals.len(), 1);
        let signal = &signals[0];
        assert_eq!(signal.provider, "EvilProvider");
        assert!(!signal.detail.contains('\u{202E}'));
        assert!(!signal.detail.contains('\u{200F}'));
        assert!(signal.detail.contains("Game.exe"), "{}", signal.detail);
    }
}
