//! Rewrite board-local links only. No fetch ever follows a URL from a bundle.
use super::*;
use percent_encoding::{AsciiSet, NON_ALPHANUMERIC, percent_decode_str, utf8_percent_encode};
use pulldown_cmark::{Event, Parser, Tag};
use std::ops::Range;
const SEGMENT: &AsciiSet = &NON_ALPHANUMERIC
    .remove(b'-')
    .remove(b'.')
    .remove(b'_')
    .remove(b'~');
const PATH: &AsciiSet = &SEGMENT.remove(b'/');
pub(super) static ATT: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?:/v1/attachments/|#file/)(att_[A-Za-z0-9_-]+)").unwrap());
static STORAGE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?:https?://[^\s<>"'\[\]]+)?/v1/storage/[^/\s<>"'()\[\]]+/[^\s<>"'\[\]]+"#)
        .unwrap()
});

pub(super) struct Link {
    pub handle: String,
    pub path: String,
    range: Range<usize>,
    absolute: bool,
}
pub(super) fn storage(body: &str, source: &str) -> Result<Vec<Link>> {
    if !body.contains("/v1/storage/") {
        return Ok(vec![]);
    }
    let mut masked = body.to_owned();
    for (event, range) in Parser::new(body).into_offset_iter() {
        if matches!(event, Event::Code(_) | Event::Start(Tag::CodeBlock(_))) {
            masked.replace_range(range.clone(), &" ".repeat(range.len()));
        }
    }
    let mut refs = Vec::new();
    for m in STORAGE.find_iter(&masked) {
        let mut depth = 0;
        let mut text = m.as_str();
        for (pos, ch) in text.char_indices() {
            match ch {
                '(' => depth += 1,
                ')' if depth == 0 => {
                    text = &text[..pos];
                    break;
                }
                ')' => depth -= 1,
                '?' | '#' => {
                    text = &text[..pos];
                    break;
                }
                _ => {}
            }
        }
        let absolute = !text.starts_with('/');
        let Some(local) = (if absolute {
            text.strip_prefix(source.trim_end_matches('/'))
        } else {
            Some(text)
        }) else {
            continue;
        };
        let Some((handle, path)) = local
            .strip_prefix("/v1/storage/")
            .and_then(|v| v.split_once('/'))
        else {
            continue;
        };
        if handle.is_empty() || path.is_empty() || path.ends_with('/') {
            continue;
        }
        let handle = percent_decode_str(handle).decode_utf8_lossy().into_owned();
        let path = files::checked(&percent_decode_str(path).decode_utf8_lossy())?.to_owned();
        refs.push(Link {
            handle,
            path,
            absolute,
            range: m.start()..m.start() + text.len(),
        });
    }
    Ok(refs)
}
pub(super) struct Rewrite<'a> {
    pub source: &'a str,
    pub aliases: HashMap<(String, String), String>,
    pub attachments: HashMap<String, String>,
}
impl Rewrite<'_> {
    pub fn body(&self, text: &str) -> Result<String> {
        let mut out = String::new();
        let mut start = 0;
        let source = self.source.trim_end_matches('/');
        for m in ATT.captures_iter(text) {
            let Some(new) = self.attachments.get(&m[1]) else {
                continue;
            };
            let whole = m.get(0).unwrap();
            let mut offset = whole.start();
            let prefix = if whole.as_str().starts_with('#') {
                "#file/"
            } else {
                if text[..offset].ends_with(source) {
                    offset -= source.len()
                } else if text[..offset]
                    .bytes()
                    .next_back()
                    .is_some_and(|ch| ch.is_ascii_alphanumeric() || b"_./:-".contains(&ch))
                {
                    continue;
                }
                "/v1/attachments/"
            };
            if offset < start {
                continue;
            }
            out.push_str(&text[start..offset]);
            out.push_str(prefix);
            out.push_str(new);
            start = whole.end();
        }
        out.push_str(&text[start..]);
        let mut result = String::new();
        start = 0;
        for link in storage(&out, source)? {
            let Some(target) = self.aliases.get(&(link.handle.clone(), link.path.clone())) else {
                continue;
            };
            if !link.absolute && target == &link.handle {
                continue;
            }
            result.push_str(&out[start..link.range.start]);
            result.push_str(&format!(
                "/v1/storage/{}/{}",
                utf8_percent_encode(target, SEGMENT),
                utf8_percent_encode(&link.path, PATH)
            ));
            start = link.range.end;
        }
        result.push_str(&out[start..]);
        Ok(result)
    }
}
