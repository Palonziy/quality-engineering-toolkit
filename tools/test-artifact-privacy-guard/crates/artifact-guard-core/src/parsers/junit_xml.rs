use std::path::{Component, Path, PathBuf};

use quick_xml::Reader;
use quick_xml::events::{BytesStart, Event};
use regex::Regex;

use crate::error::GuardError;
use crate::model::{ArtifactFormat, ArtifactLocation, FileCoverageStatus};

use super::{InspectableSegment, MAX_NESTED_DEPTH, ParsedArtifact};

const MAX_DOCTYPE_BYTES: usize = 64 * 1024;

pub(crate) fn resolve_general_ref(name: &str) -> Option<String> {
    match name {
        "amp" => Some("&".to_string()),
        "lt" => Some("<".to_string()),
        "gt" => Some(">".to_string()),
        "quot" => Some("\"".to_string()),
        "apos" => Some("'".to_string()),
        _ => {
            let num = name.strip_prefix('#')?;
            let code = if let Some(hex) = num.strip_prefix('x').or_else(|| num.strip_prefix('X')) {
                u32::from_str_radix(hex, 16).ok()?
            } else {
                num.parse::<u32>().ok()?
            };
            char::from_u32(code).map(|c| c.to_string())
        }
    }
}

pub(crate) fn line_of(newlines: &[usize], pos: usize) -> usize {
    newlines.partition_point(|&p| p < pos) + 1
}

fn safe_attachment_path(base: &Path, raw: &str) -> Option<PathBuf> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.contains('\0') {
        return None;
    }
    let rel = Path::new(trimmed);
    for comp in rel.components() {
        match comp {
            Component::Normal(_) | Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => return None,
        }
    }
    Some(base.join(rel))
}

fn xml_err(label: &str, pos: usize, err: impl std::fmt::Display) -> GuardError {
    GuardError::InputParse {
        path: label.to_string(),
        detail: format!("Malformed XML near byte {pos}: {err}"),
    }
}

struct JunitCtx {
    suites: Vec<Option<String>>,
    testcase: Option<String>,
    depth: usize,
}

fn element_name(e: &BytesStart<'_>) -> String {
    e.local_name().as_ref().to_ascii_lowercase()
}

fn collect_attrs(
    e: &BytesStart<'_>,
    label: &str,
    pos: usize,
) -> Result<Vec<(String, String)>, GuardError> {
    let mut out = Vec::new();
    for attr in e.attributes() {
        let attr = attr.map_err(|err| xml_err(label, pos, err))?;
        let key = attr.key.as_ref().to_string();
        let value = attr
            .normalized_value(quick_xml::XmlVersion::default())
            .map_err(|err| xml_err(label, pos, err))?
            .into_owned();
        out.push((key, value));
    }
    Ok(out)
}

fn push_attr_segments(
    name: &str,
    attrs: &[(String, String)],
    ctx: &JunitCtx,
    line: usize,
    segments: &mut Vec<InspectableSegment>,
) {
    let prop_name = attrs
        .iter()
        .find(|(k, _)| k == "name")
        .map(|(_, v)| v.clone());
    for (key, value) in attrs {
        if value.is_empty() {
            continue;
        }
        let interesting = matches!(
            (name, key.as_str()),
            ("property", "value")
                | ("failure", "message")
                | ("error", "message")
                | ("skipped", "message")
                | ("testcase", "name")
                | ("testsuite", "hostname")
        );
        if !interesting {
            continue;
        }
        let field_name = if name == "property" && key == "value" {
            prop_name.clone()
        } else {
            Some(key.clone())
        };
        segments.push(InspectableSegment {
            location: ArtifactLocation::JunitNode {
                suite: ctx.suites.last().cloned().flatten(),
                testcase: ctx.testcase.clone(),
                section: format!("{name}@{key}"),
                line: Some(line),
            },
            field_name,
            field_path: Some(format!("{name}/@{key}")),
            text: value.clone(),
            line_offset: line,
            is_sensitive_context: false,
            skip_generic_entropy: false,
        });
    }
}

pub fn parse_junit_xml(bytes: &[u8], file_path: &Path) -> Result<ParsedArtifact, GuardError> {
    let label = file_path.display().to_string();
    let mut warnings = Vec::new();
    if std::str::from_utf8(bytes).is_err() {
        warnings.push("Invalid UTF-8 replaced with U+FFFD before XML parsing".to_string());
    }
    let source = String::from_utf8_lossy(bytes);
    let newlines: Vec<usize> = source
        .bytes()
        .enumerate()
        .filter(|(_, b)| *b == b'\n')
        .map(|(i, _)| i)
        .collect();

    let attachment_re = Regex::new(r"\[\[ATTACHMENT\|([^\]\r\n]+)\]\]")
        .map_err(|e| GuardError::Internal(format!("attachment regex compile failure: {e}")))?;
    let base_dir = file_path
        .parent()
        .map(Path::to_path_buf)
        .unwrap_or_default();

    let mut reader = Reader::from_str(&source);
    reader.config_mut().trim_text(false);

    let mut ctx = JunitCtx {
        suites: Vec::new(),
        testcase: None,
        depth: 0,
    };
    let mut stack: Vec<String> = Vec::new();
    let mut segments = Vec::new();
    let mut attachments = Vec::new();
    let mut text_acc = String::new();
    let mut text_line = 1usize;
    let mut saw_root = false;

    let flush = |text_acc: &mut String,
                 text_line: usize,
                 stack: &[String],
                 ctx: &JunitCtx,
                 segments: &mut Vec<InspectableSegment>,
                 attachments: &mut Vec<PathBuf>,
                 warnings: &mut Vec<String>| {
        if text_acc.trim().is_empty() {
            text_acc.clear();
            return;
        }
        let section = stack.last().cloned().unwrap_or_else(|| "text".to_string());
        if section == "system-out" || section == "system-err" {
            for caps in attachment_re.captures_iter(text_acc) {
                if let Some(m) = caps.get(1) {
                    match safe_attachment_path(&base_dir, m.as_str()) {
                        Some(p) => attachments.push(p),
                        None => warnings.push(format!(
                            "Blocked unsafe JUnit attachment reference at line {text_line}"
                        )),
                    }
                }
            }
        }
        for (offset, line) in text_acc.lines().enumerate() {
            if line.trim().is_empty() {
                continue;
            }
            let abs_line = text_line + offset;
            segments.push(InspectableSegment {
                location: ArtifactLocation::JunitNode {
                    suite: ctx.suites.last().cloned().flatten(),
                    testcase: ctx.testcase.clone(),
                    section: section.clone(),
                    line: Some(abs_line),
                },
                field_name: None,
                field_path: Some(format!("{section}/text()")),
                text: line.to_string(),
                line_offset: abs_line,
                is_sensitive_context: false,
                skip_generic_entropy: false,
            });
        }
        text_acc.clear();
    };

    loop {
        let pos = usize::try_from(reader.buffer_position()).unwrap_or(usize::MAX);
        let event = reader.read_event().map_err(|e| xml_err(&label, pos, e))?;
        match event {
            Event::Start(e) => {
                flush(
                    &mut text_acc,
                    text_line,
                    &stack,
                    &ctx,
                    &mut segments,
                    &mut attachments,
                    &mut warnings,
                );
                let name = element_name(&e);
                if !saw_root {
                    saw_root = true;
                    if name != "testsuites" && name != "testsuite" {
                        return Err(GuardError::InputParse {
                            path: label,
                            detail: format!("Unexpected JUnit root element <{name}>"),
                        });
                    }
                }
                ctx.depth += 1;
                if ctx.depth > MAX_NESTED_DEPTH {
                    return Err(GuardError::SafetyLimitExceeded {
                        path: label,
                        limit: "max_xml_depth".to_string(),
                        detail: format!("XML nesting exceeds {MAX_NESTED_DEPTH} levels"),
                    });
                }
                let line = line_of(&newlines, pos);
                let attrs = collect_attrs(&e, &label, pos)?;
                if name == "testsuite" {
                    ctx.suites.push(
                        attrs
                            .iter()
                            .find(|(k, _)| k == "name")
                            .map(|(_, v)| v.clone()),
                    );
                }
                if name == "testcase" {
                    ctx.testcase = attrs
                        .iter()
                        .find(|(k, _)| k == "name")
                        .map(|(_, v)| v.clone());
                }
                push_attr_segments(&name, &attrs, &ctx, line, &mut segments);
                stack.push(name);
                text_line = line;
            }
            Event::Empty(e) => {
                flush(
                    &mut text_acc,
                    text_line,
                    &stack,
                    &ctx,
                    &mut segments,
                    &mut attachments,
                    &mut warnings,
                );
                let name = element_name(&e);
                let line = line_of(&newlines, pos);
                let attrs = collect_attrs(&e, &label, pos)?;
                push_attr_segments(&name, &attrs, &ctx, line, &mut segments);
            }
            Event::End(_) => {
                flush(
                    &mut text_acc,
                    text_line,
                    &stack,
                    &ctx,
                    &mut segments,
                    &mut attachments,
                    &mut warnings,
                );
                if let Some(name) = stack.pop() {
                    if name == "testcase" {
                        ctx.testcase = None;
                    } else if name == "testsuite" {
                        ctx.suites.pop();
                    }
                }
                ctx.depth = ctx.depth.saturating_sub(1);
            }
            Event::Text(t) => {
                if text_acc.is_empty() {
                    text_line = line_of(&newlines, pos);
                }
                let decoded = t.xml_content(quick_xml::XmlVersion::default());
                text_acc.push_str(&decoded);
            }
            Event::CData(c) => {
                if text_acc.is_empty() {
                    text_line = line_of(&newlines, pos);
                }
                text_acc.push_str(c.as_ref());
            }
            Event::GeneralRef(r) => {
                let name = r.as_ref().to_string();
                match resolve_general_ref(&name) {
                    Some(resolved) => text_acc.push_str(&resolved),
                    None => {
                        text_acc.push('&');
                        text_acc.push_str(&name);
                        text_acc.push(';');
                    }
                }
            }
            Event::DocType(d) => {
                if d.len() > MAX_DOCTYPE_BYTES {
                    return Err(GuardError::SafetyLimitExceeded {
                        path: label,
                        limit: "max_doctype_bytes".to_string(),
                        detail: "DOCTYPE declaration exceeds 64 KB".to_string(),
                    });
                }
                warnings.push("DOCTYPE present; external entities are never resolved".to_string());
            }
            Event::Eof => break,
            _ => {}
        }
    }

    if !saw_root {
        return Err(GuardError::InputParse {
            path: label,
            detail: "XML document has no root element".to_string(),
        });
    }

    for att in &attachments {
        if !att.exists() {
            warnings.push(format!(
                "Referenced JUnit attachment not found: {}",
                att.display()
            ));
        }
    }

    Ok(ParsedArtifact {
        format: ArtifactFormat::JunitXml,
        status: FileCoverageStatus::Inspected,
        segments,
        warnings,
        discovered_attachments: attachments,
        uninspected_reason: None,
    })
}
