use std::io::Cursor;

use quick_xml::events::{BytesCData, BytesStart, BytesText, Event};
use quick_xml::{Reader, Writer};

use crate::config::RedactionPolicyConfig;
use crate::detectors::DetectionEngine;
use crate::error::GuardError;
use crate::model::FieldRedactionEntry;

use super::policy::apply_redaction_to_text;

pub fn sanitize_junit_xml_bytes(
    bytes: &[u8],
    engine: &DetectionEngine,
    policy: &RedactionPolicyConfig,
    salt: &str,
    path_label: &str,
) -> Result<(Vec<u8>, Vec<FieldRedactionEntry>), GuardError> {
    let mut reader = Reader::from_reader(bytes);
    reader.config_mut().trim_text(false);
    let mut writer = Writer::new(Cursor::new(Vec::new()));
    let mut entries = Vec::new();
    let mut buf = Vec::new();
    let mut node_index = 0usize;

    loop {
        match reader.read_event_into(&mut buf) {
            Ok(Event::Eof) => break,
            Ok(Event::Start(e)) => {
                node_index += 1;
                let sanitized =
                    sanitize_start_tag(&e, node_index, engine, policy, salt, &mut entries);
                writer.write_event(Event::Start(sanitized)).map_err(|err| {
                    GuardError::OutputViolation {
                        path: path_label.to_string(),
                        detail: format!("XML write error: {err}"),
                    }
                })?;
            }
            Ok(Event::Empty(e)) => {
                node_index += 1;
                let sanitized =
                    sanitize_start_tag(&e, node_index, engine, policy, salt, &mut entries);
                writer.write_event(Event::Empty(sanitized)).map_err(|err| {
                    GuardError::OutputViolation {
                        path: path_label.to_string(),
                        detail: format!("XML write error: {err}"),
                    }
                })?;
            }
            Ok(Event::Text(t)) => {
                let decoded = t.xml_content(quick_xml::XmlVersion::default()).into_owned();
                let loc = format!("junit.text#{node_index}");
                let (rewritten, mut new_entries) =
                    apply_redaction_to_text(&decoded, engine, None, false, policy, salt, &loc);
                if new_entries.is_empty() {
                    writer.write_event(Event::Text(t))
                } else {
                    entries.append(&mut new_entries);
                    writer.write_event(Event::Text(BytesText::new(&rewritten)))
                }
                .map_err(|err| GuardError::OutputViolation {
                    path: path_label.to_string(),
                    detail: format!("XML text write error: {err}"),
                })?;
            }
            Ok(Event::CData(c)) => {
                let decoded = c.as_ref().to_string();
                let loc = format!("junit.cdata#{node_index}");
                let (rewritten, mut new_entries) =
                    apply_redaction_to_text(&decoded, engine, None, false, policy, salt, &loc);
                if new_entries.is_empty() {
                    writer.write_event(Event::CData(c))
                } else {
                    entries.append(&mut new_entries);
                    writer.write_event(Event::CData(BytesCData::new(&rewritten)))
                }
                .map_err(|err| GuardError::OutputViolation {
                    path: path_label.to_string(),
                    detail: format!("XML cdata write error: {err}"),
                })?;
            }
            Ok(other) => {
                writer
                    .write_event(other)
                    .map_err(|err| GuardError::OutputViolation {
                        path: path_label.to_string(),
                        detail: format!("XML passthrough error: {err}"),
                    })?;
            }
            Err(err) => {
                return Err(GuardError::InputParse {
                    path: path_label.to_string(),
                    detail: format!("Malformed XML during sanitization: {err}"),
                });
            }
        }
        buf.clear();
    }

    Ok((writer.into_inner().into_inner(), entries))
}

fn sanitize_start_tag(
    tag: &BytesStart<'_>,
    node_index: usize,
    engine: &DetectionEngine,
    policy: &RedactionPolicyConfig,
    salt: &str,
    entries: &mut Vec<FieldRedactionEntry>,
) -> BytesStart<'static> {
    let tag_name = tag.name().as_ref().to_string();
    let mut rebuilt = BytesStart::new(tag_name.clone());

    for attr_res in tag.attributes() {
        let Ok(attr) = attr_res else {
            continue;
        };
        let key = attr.key.as_ref().to_string();
        let val = attr
            .normalized_value(quick_xml::XmlVersion::default())
            .map(|c| c.into_owned())
            .unwrap_or_else(|_| attr.value.as_ref().to_string());
        let loc = format!("junit.{tag_name}@{key}#{node_index}");
        let (rewritten, mut new_entries) =
            apply_redaction_to_text(&val, engine, Some(&key), false, policy, salt, &loc);
        if new_entries.is_empty() {
            rebuilt.push_attribute((key.as_str(), val.as_str()));
        } else {
            entries.append(&mut new_entries);
            rebuilt.push_attribute((key.as_str(), rewritten.as_str()));
        }
    }

    rebuilt
}
