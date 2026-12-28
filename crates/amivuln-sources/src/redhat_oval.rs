// SPDX-FileCopyrightText: 2026 amivuln contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! What Red Hat's OVAL "including unpatched" file adds to OSV: the CVEs that
//! have no fix yet (ADR-0014) and the module stream each module build belongs
//! to (ADR-0023).
//!
//! OSV holds only Red Hat advisories that shipped a fix, so a CVE Red Hat has
//! not fixed is invisible there. The OVAL v2 file for a RHEL release lists them
//! with a resolution state per component. It is a `.bz2` of about 11 MB that
//! expands to about 650 MB of XML, so it is streamed through bounded readers and
//! reduced to `(component, CVE, state, severity)` and `(build id, stream)`;
//! only that is kept.
//!
//! The data is published by Red Hat under CC BY 4.0: what is redistributed from
//! it must credit Red Hat and link to the original.

use crate::parbz2;
use std::collections::{BTreeMap, BTreeSet};
use std::io::{BufReader, Read};

use amivuln_core::{Severity, module_build_id};
use quick_xml::Reader;
use quick_xml::XmlVersion;
use quick_xml::events::{BytesStart, Event};

use crate::fixes::{VendorFixes, severity_of as fix_severity};
use crate::is_cve_id;

/// Largest compressed file accepted; the real one for RHEL 9 is 10.8 MB.
pub const MAX_COMPRESSED_BYTES: usize = 64 * 1024 * 1024;
/// Most XML bytes read after decompression; the real one is about 650 MB.
pub const MAX_EXPANDED_BYTES: u64 = 2 * 1024 * 1024 * 1024;
/// Deepest element nesting accepted; the real data is 9 deep at most.
const MAX_DEPTH: usize = 24;
/// Most entries kept; the real index has under 100,000.
const MAX_ENTRIES: usize = 2_000_000;
/// Most modules one `<criteria>` may require; the real data requires one.
const MAX_MODULES_PER_CRITERIA: usize = 16;
/// Most module builds under one `<criteria>`; the real data has 17 at most.
const MAX_BUILDS_PER_CRITERIA: usize = 4096;

/// Why the file could not be read.
#[derive(Debug, thiserror::Error)]
pub enum OvalError {
    /// The compressed file is larger than the limit.
    #[error("the OVAL file is larger than {MAX_COMPRESSED_BYTES} bytes")]
    TooLarge,
    /// The XML is larger than the limit once expanded, or too deep.
    #[error("the OVAL file expands beyond the limits")]
    Bomb,
    /// The file is not the expected data.
    #[error("invalid OVAL data: {0}")]
    Invalid(String),
}

/// Red Hat's state for a CVE it has not fixed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum State {
    /// Affected, a fix is planned.
    Affected,
    /// The fix is postponed.
    FixDeferred,
    /// Red Hat will not fix it.
    WillNotFix,
    /// The product is out of the support scope for it.
    OutOfSupportScope,
}

impl State {
    /// The words Red Hat uses.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Affected => "Affected",
            Self::FixDeferred => "Fix deferred",
            Self::WillNotFix => "Will not fix",
            Self::OutOfSupportScope => "Out of support scope",
        }
    }

    /// `Under investigation` and anything unknown is not a statement that the
    /// package is affected, so it is not kept.
    fn parse(text: &str) -> Option<Self> {
        match text {
            "Affected" => Some(Self::Affected),
            "Fix deferred" => Some(Self::FixDeferred),
            "Will not fix" => Some(Self::WillNotFix),
            "Out of support scope" => Some(Self::OutOfSupportScope),
            _ => None,
        }
    }
}

/// One unfixed CVE with Red Hat's state for it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Unpatched {
    /// CVE id.
    pub cve: String,
    /// What Red Hat says about it.
    pub state: State,
    /// Severity as Red Hat rates it.
    pub severity: Severity,
}

/// The module streams of Red Hat's module builds, by build id.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct ModuleBuilds(BTreeMap<String, BTreeSet<String>>);

/// A stream as compared: the `-devel` companion of a module (`virt-devel:rhel`)
/// is built with it and shares its build ids.
fn without_devel(stream: &str) -> (&str, &str) {
    let (name, rest) = stream.split_once(':').unwrap_or((stream, ""));
    (name.strip_suffix("-devel").unwrap_or(name), rest)
}

impl ModuleBuilds {
    /// One line per build id, `id<TAB>stream stream`: the form a source that
    /// reads a large file keeps in the cache.
    #[must_use]
    pub fn to_reduced(&self) -> Vec<u8> {
        let mut out = String::new();
        for (id, streams) in &self.0 {
            out.push_str(id);
            for (i, stream) in streams.iter().enumerate() {
                out.push(if i == 0 { '\t' } else { ' ' });
                out.push_str(stream);
            }
            out.push('\n');
        }
        out.into_bytes()
    }

    /// Reads what [`Self::to_reduced`] wrote; `None` when a line is not in that
    /// form.
    #[must_use]
    pub fn from_reduced(bytes: &[u8]) -> Option<Self> {
        let mut builds = Self::default();
        for line in std::str::from_utf8(bytes).ok()?.lines() {
            let (id, streams) = line.split_once('\t')?;
            if id.is_empty() || !streams.split(' ').all(is_stream) {
                return None;
            }
            for stream in streams.split(' ') {
                builds.insert(id, stream);
            }
        }
        Some(builds)
    }

    /// Adds every build `other` knows.
    pub fn merge(&mut self, other: Self) {
        for (id, streams) in other.0 {
            self.0.entry(id).or_default().extend(streams);
        }
    }

    /// Whether any build is known.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Records that the module build `id` belongs to `stream` (`nodejs:22`).
    pub fn insert(&mut self, id: &str, stream: &str) {
        self.0
            .entry(id.to_owned())
            .or_default()
            .insert(stream.to_owned());
    }

    /// Whether the module build named in `version` is of `stream`
    /// (`nodejs:22`). False for a build the file does not list.
    #[must_use]
    pub fn built_for(&self, version: &str, stream: &str) -> bool {
        module_build_id(version)
            .and_then(|id| self.0.get(id))
            .is_some_and(|streams| {
                streams
                    .iter()
                    .any(|s| without_devel(s) == without_devel(stream))
            })
    }
}

/// What one `<criteria>` element holds: the modules it requires, and the module
/// builds named under it that no inner element has given a module.
#[derive(Default)]
struct Criteria {
    alternatives: bool,
    modules: BTreeSet<String>,
    builds: BTreeSet<String>,
}

fn attribute(element: &BytesStart<'_>, name: &str) -> Option<String> {
    element
        .attributes()
        .flatten()
        .find(|a| a.key.as_ref() == name)
        .and_then(|a| a.normalized_value(XmlVersion::Implicit1_0).ok())
        .map(std::borrow::Cow::into_owned)
}

impl Definition {
    /// Takes the text of an element that ends inside the definition.
    fn read(&mut self, name: &str, parent: Option<&str>, text: &str, resolving: bool) {
        match (name, parent) {
            ("cve", Some("advisory")) if is_cve_id(text) => self.cves.push(text.to_owned()),
            ("severity", Some("advisory")) => self.severity = Some(text.to_owned()),
            ("component", Some("resolution")) => {
                if let Some((_, components)) = self.resolutions.last_mut()
                    && resolving
                {
                    components.push(text.to_owned());
                }
            }
            _ => {}
        }
    }
}

/// A `name:stream` that can be kept in a line of the reduced form.
fn is_stream(text: &str) -> bool {
    text.contains(':')
        && text
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b":._+-".contains(&b))
}

impl Criteria {
    /// Reads a `<criterion>`: `Module nodejs:22 is enabled`, or `nodejs is
    /// earlier than 1:22.23.4-2.module+el8.10.0+25285+c731a801`.
    fn read(&mut self, criterion: &BytesStart<'_>) -> Result<(), OvalError> {
        let (mut comment, mut negated) = (None, false);
        // The attributes are walked once: the file has millions of criteria.
        for a in criterion.attributes().flatten() {
            match a.key.as_ref() {
                "comment" => comment = a.normalized_value(XmlVersion::Implicit1_0).ok(),
                "negate" => negated = a.value.as_ref() == "true",
                _ => {}
            }
        }
        let Some(comment) = comment.filter(|_| !negated) else {
            return Ok(());
        };
        if let Some(module) = comment
            .strip_prefix("Module ")
            .and_then(|c| c.strip_suffix(" is enabled"))
        {
            if is_stream(module) {
                self.modules.insert(module.to_owned());
            }
        } else if let Some((_, version)) = comment.split_once(" is earlier than ")
            && let Some(id) = module_build_id(version)
        {
            self.builds.insert(id.to_owned());
        }
        self.bounded()
    }

    /// Every module of an element is paired with every build under it, so both
    /// numbers are limited.
    fn bounded(&self) -> Result<(), OvalError> {
        if self.modules.len() > MAX_MODULES_PER_CRITERIA
            || self.builds.len() > MAX_BUILDS_PER_CRITERIA
        {
            return Err(OvalError::Bomb);
        }
        Ok(())
    }
}

/// Unfixed CVEs by component name (a source or binary package name), and the
/// module builds.
///
/// A CVE is listed against every sub-package it touches (the kernel alone has
/// hundreds), so the 12,000 rows are kept once and each component points at
/// the rows that name it.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct UnpatchedIndex {
    rows: Vec<Unpatched>,
    by_component: BTreeMap<String, Vec<u32>>,
    builds: ModuleBuilds,
    fixes: VendorFixes,
}

/// What a patch definition has said so far: the builds that fix its CVEs
/// (ADR-0040). Inactive outside one, where every method does nothing.
#[derive(Default)]
struct Patch {
    active: bool,
    severity: Option<String>,
    /// The impact of the CVE being read.
    impact: Option<String>,
    /// Each CVE with its own impact, when stated.
    cves: Vec<(String, Option<String>)>,
    packages: Vec<(String, String)>,
}

impl Patch {
    fn open(&mut self, active: bool) {
        *self = Self {
            active,
            ..Self::default()
        };
    }

    fn cve_starts(&mut self, element: &BytesStart<'_>) {
        if self.active {
            self.impact = attribute(element, "impact");
        }
    }

    /// Reads `openssl is earlier than 1:3.0.7-27.el9`.
    fn read_criterion(
        &mut self,
        criterion: &BytesStart<'_>,
        entries: usize,
    ) -> Result<usize, OvalError> {
        if !self.active {
            return Ok(entries);
        }
        let Some(comment) = attribute(criterion, "comment") else {
            return Ok(entries);
        };
        let Some((name, build)) = comment.split_once(" is earlier than ") else {
            return Ok(entries);
        };
        if entries >= MAX_ENTRIES || self.packages.len() >= MAX_BUILDS_PER_CRITERIA {
            return Err(OvalError::Bomb);
        }
        self.packages.push((name.to_owned(), build.to_owned()));
        Ok(entries + 1)
    }

    fn element_ends(&mut self, name: &str, parent: Option<&str>, text: &str) {
        if !self.active || parent != Some("advisory") {
            return;
        }
        match name {
            "cve" => self.cves.push((text.to_owned(), self.impact.take())),
            "severity" => self.severity = Some(text.to_owned()),
            _ => {}
        }
    }

    /// Ends the definition; false when the fixes exceed their limit.
    fn close(&mut self, fixes: &mut VendorFixes) -> bool {
        let done = std::mem::take(self);
        let fallback = done
            .severity
            .as_deref()
            .map_or(Severity::Unknown, fix_severity);
        let mut groups: BTreeMap<Severity, Vec<String>> = BTreeMap::new();
        for (cve, impact) in done.cves {
            let severity = impact.as_deref().map_or(fallback, fix_severity);
            groups.entry(severity).or_default().push(cve);
        }
        groups.into_iter().all(|(severity, cves)| {
            let packages = done.packages.iter().map(|(n, b)| (n.as_str(), b.as_str()));
            fixes.add(severity, &cves, packages)
        })
    }
}

fn has_class(element: &BytesStart<'_>, class: &str) -> bool {
    element
        .attributes()
        .flatten()
        .any(|a| a.key.as_ref() == "class" && a.value.as_ref() == class)
}

fn severity_of(text: &str) -> Severity {
    match text {
        "Critical" => Severity::Critical,
        "Important" => Severity::High,
        "Moderate" => Severity::Medium,
        "Low" => Severity::Low,
        _ => Severity::Unknown,
    }
}

fn severity_word(s: Severity) -> &'static str {
    match s {
        Severity::Critical => "Critical",
        Severity::High => "Important",
        Severity::Medium => "Moderate",
        Severity::Low => "Low",
        Severity::Unknown => "Unknown",
    }
}

/// What one `<definition>` has said so far.
#[derive(Default)]
struct Definition {
    cves: Vec<String>,
    severity: Option<String>,
    resolutions: Vec<(State, Vec<String>)>,
}

impl UnpatchedIndex {
    /// Streams a `.bz2` OVAL file into the index.
    ///
    /// # Errors
    ///
    /// Fails on an oversized file, an expansion beyond the limits, or XML that
    /// is not the expected shape.
    pub fn parse_bz2(compressed: &[u8]) -> Result<Self, OvalError> {
        if compressed.len() > MAX_COMPRESSED_BYTES {
            return Err(OvalError::TooLarge);
        }
        let threads = std::thread::available_parallelism()
            .map_or(1, std::num::NonZero::get)
            .min(parbz2::MAX_THREADS);
        if threads > 1
            && let Some(blocks) = parbz2::blocks(compressed)
        {
            // The file is hundreds of MB inside, and most of the time goes
            // to decompressing it.
            let parsed = std::thread::scope(|scope| {
                let reader = parbz2::Parallel::start(scope, compressed, &blocks, threads);
                Self::parse_xml(reader.take(MAX_EXPANDED_BYTES + 1))
            });
            // Whatever went wrong is told by reading it again in one piece.
            if parsed.is_ok() {
                return parsed;
            }
        }
        let decoder = bzip2_rs::DecoderReader::new(compressed);
        Self::parse_xml(decoder.take(MAX_EXPANDED_BYTES + 1))
    }

    /// Reads the XML itself. Split from [`Self::parse_bz2`] so the reader
    /// can be bounded by the caller.
    fn parse_xml(input: impl Read) -> Result<Self, OvalError> {
        let mut reader = Reader::from_reader(BufReader::with_capacity(64 * 1024, input));
        let mut buf = Vec::new();
        let mut path: Vec<String> = Vec::new();
        let mut text = String::new();
        let mut def: Option<Definition> = None;
        let mut fixing = Patch::default();
        let mut state: Option<State> = None;
        let mut criteria: Vec<Criteria> = Vec::new();
        let mut index = Self::default();
        let mut entries = 0usize;
        loop {
            buf.clear();
            let event = reader
                .read_event_into(&mut buf)
                .map_err(|e| OvalError::Invalid(e.to_string()))?;
            if reader.buffer_position() > MAX_EXPANDED_BYTES {
                return Err(OvalError::Bomb);
            }
            match event {
                Event::Start(e) => {
                    if path.len() >= MAX_DEPTH {
                        return Err(OvalError::Bomb);
                    }
                    let name = e.local_name().as_ref().to_owned();
                    text.clear();
                    match name.as_str() {
                        "definition" => {
                            def = has_class(&e, "vulnerability").then(Definition::default);
                            fixing.open(has_class(&e, "patch"));
                        }
                        "cve" => fixing.cve_starts(&e),
                        "criteria" => criteria.push(Criteria {
                            alternatives: attribute(&e, "operator").is_some_and(|o| o == "OR"),
                            ..Criteria::default()
                        }),
                        "criterion" => {
                            if let Some(open) = criteria.last_mut() {
                                open.read(&e)?;
                            }
                            entries = fixing.read_criterion(&e, entries)?;
                        }
                        "resolution" if def.is_some() => {
                            state = attribute(&e, "state").and_then(|v| State::parse(&v));
                            if let (Some(d), Some(s)) = (def.as_mut(), state) {
                                d.resolutions.push((s, Vec::new()));
                            }
                        }
                        _ => {}
                    }
                    path.push(name);
                }
                Event::Empty(e) => {
                    if e.local_name().as_ref() == "criterion" {
                        if let Some(open) = criteria.last_mut() {
                            open.read(&e)?;
                        }
                        entries = fixing.read_criterion(&e, entries)?;
                    }
                }
                Event::Text(t) => {
                    if def.is_some() || fixing.active {
                        text.push_str(&t.xml_content(XmlVersion::Implicit1_0));
                    }
                }
                Event::End(_) => {
                    let name = path.pop().unwrap_or_default();
                    if let Some(d) = def.as_mut() {
                        let parent = path.last().map(String::as_str);
                        d.read(&name, parent, text.trim(), state.is_some());
                    }
                    fixing.element_ends(&name, path.last().map(String::as_str), text.trim());
                    if name == "resolution" {
                        state = None;
                    }
                    if name == "criteria"
                        && let Some(closed) = criteria.pop()
                    {
                        entries = index.add_builds(closed, criteria.last_mut(), entries)?;
                    }
                    if name == "definition"
                        && let Some(d) = def.take()
                    {
                        entries = index.add(d, entries)?;
                    }
                    if name == "definition" && !fixing.close(&mut index.fixes) {
                        return Err(OvalError::Bomb);
                    }
                    text.clear();
                }
                Event::Eof => break,
                _ => {}
            }
        }
        if index.by_component.is_empty() {
            return Err(OvalError::Invalid(
                "no unfixed CVE found: this is not an OVAL file with unpatched data".into(),
            ));
        }
        index.finish();
        Ok(index)
    }

    fn add(&mut self, def: Definition, mut entries: usize) -> Result<usize, OvalError> {
        let severity = def
            .severity
            .as_deref()
            .map_or(Severity::Unknown, severity_of);
        for (state, components) in def.resolutions {
            for cve in &def.cves {
                // A row takes memory even when no component points at it.
                entries += components.len().max(1);
                if entries > MAX_ENTRIES {
                    return Err(OvalError::Bomb);
                }
                let row = u32::try_from(self.rows.len()).map_err(|_| OvalError::Bomb)?;
                self.rows.push(Unpatched {
                    cve: cve.clone(),
                    state,
                    severity,
                });
                for component in &components {
                    self.by_component
                        .entry(component.clone())
                        .or_default()
                        .push(row);
                }
            }
        }
        Ok(entries)
    }

    /// Gives the builds under a `<criteria>` to the module it requires, or to
    /// the element around it when it requires none.
    fn add_builds(
        &mut self,
        closed: Criteria,
        parent: Option<&mut Criteria>,
        mut entries: usize,
    ) -> Result<usize, OvalError> {
        if closed.modules.is_empty() {
            if let Some(parent) = parent {
                parent.builds.extend(closed.builds);
                parent.bounded()?;
            }
        } else if !closed.alternatives {
            // The work counts, not only what is new: a file may say the same
            // builds again and again.
            entries += closed.builds.len() * closed.modules.len();
            if entries > MAX_ENTRIES {
                return Err(OvalError::Bomb);
            }
            for id in closed.builds {
                let streams = self.builds.0.entry(id).or_default();
                streams.extend(closed.modules.iter().cloned());
            }
        }
        Ok(entries)
    }

    /// The builds Red Hat says fix each CVE, in the main stream of the release.
    #[must_use]
    pub fn fixes(&self) -> &VendorFixes {
        &self.fixes
    }

    /// The module streams of the builds the file names; `None` when it names
    /// none, so nothing can be told from it.
    #[must_use]
    pub fn module_builds(&self) -> Option<&ModuleBuilds> {
        (!self.builds.0.is_empty()).then_some(&self.builds)
    }

    /// The unfixed CVEs of a component, in the order of their CVE ids.
    pub fn for_component<'a>(
        &'a self,
        name: &str,
    ) -> impl Iterator<Item = &'a Unpatched> + use<'a> {
        self.by_component
            .get(name)
            .into_iter()
            .flatten()
            .filter_map(|&row| self.rows.get(row as usize))
    }

    /// Number of `(component, CVE)` pairs.
    #[must_use]
    pub fn len(&self) -> usize {
        self.by_component.values().map(Vec::len).sum()
    }

    /// True when nothing is listed.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.by_component.is_empty()
    }

    /// Sorts each component's rows by CVE id and drops repeats.
    fn finish(&mut self) {
        let rows = &self.rows;
        let row = |i: u32| rows.get(i as usize);
        for list in self.by_component.values_mut() {
            list.sort_by(|&a, &b| match (row(a), row(b)) {
                (Some(a), Some(b)) => a.cve.cmp(&b.cve).then(a.state.cmp(&b.state)),
                _ => a.cmp(&b),
            });
            list.dedup_by(|a, b| row(*a) == row(*b));
        }
    }

    /// The reduced form kept in the cache, so the 650 MB of XML is read once
    /// per refresh, not once per run: one tab-separated line per row (CVE,
    /// state, severity, components), then one per module build (`module`, build
    /// id, streams).
    #[must_use]
    pub fn to_reduced(&self) -> Vec<u8> {
        let mut components_of: Vec<Vec<&str>> = vec![Vec::new(); self.rows.len()];
        for (component, rows) in &self.by_component {
            for &row in rows {
                if let Some(list) = components_of.get_mut(row as usize) {
                    list.push(component);
                }
            }
        }
        let mut out = String::new();
        for (row, components) in self.rows.iter().zip(&components_of) {
            if components.is_empty() {
                continue;
            }
            out.push_str(&row.cve);
            out.push('\t');
            out.push_str(row.state.as_str());
            out.push('\t');
            out.push_str(severity_word(row.severity));
            out.push('\t');
            out.push_str(&components.join(" "));
            out.push('\n');
        }
        for (id, streams) in &self.builds.0 {
            out.push_str("module\t");
            out.push_str(id);
            for (i, stream) in streams.iter().enumerate() {
                out.push(if i == 0 { '\t' } else { ' ' });
                out.push_str(stream);
            }
            out.push('\n');
        }
        out.push_str(&self.fixes.to_reduced());
        out.into_bytes()
    }

    /// Reads what [`Self::to_reduced`] wrote.
    ///
    /// # Errors
    ///
    /// Fails when a line is not in that form.
    pub fn from_reduced(bytes: &[u8]) -> Result<Self, OvalError> {
        let bad = |why: &str| OvalError::Invalid(format!("a reduced line {why}"));
        let text = std::str::from_utf8(bytes).map_err(|e| OvalError::Invalid(e.to_string()))?;
        let mut index = Self::default();
        let mut entries = 0usize;
        for line in text.lines() {
            if let Some(fix) = line.strip_prefix("fix\t") {
                if !index.fixes.read_reduced(fix) {
                    return Err(bad("has a bad fix"));
                }
                continue;
            }
            let mut f = line.split('\t');
            if let Some(module) = line.strip_prefix("module\t") {
                let (id, streams) = module
                    .split_once('\t')
                    .filter(|(_, streams)| streams.split(' ').all(is_stream))
                    .ok_or_else(|| bad("has a bad module build"))?;
                let closed = Criteria {
                    alternatives: false,
                    modules: streams.split(' ').map(str::to_owned).collect(),
                    builds: BTreeSet::from([id.to_owned()]),
                };
                entries = index.add_builds(closed, None, entries)?;
                continue;
            }
            let (Some(cve), Some(state), Some(severity), Some(components), None) =
                (f.next(), f.next(), f.next(), f.next(), f.next())
            else {
                return Err(bad("has the wrong shape"));
            };
            let state = State::parse(state).ok_or_else(|| bad("has an unknown state"))?;
            if !is_cve_id(cve) {
                return Err(bad("has a bad CVE id"));
            }
            let def = Definition {
                cves: vec![cve.to_owned()],
                severity: Some(severity.to_owned()),
                resolutions: vec![(
                    state,
                    components
                        .split(' ')
                        .filter(|c| !c.is_empty())
                        .map(str::to_owned)
                        .collect(),
                )],
            };
            entries = index.add(def, entries)?;
        }
        index.finish();
        Ok(index)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const XML: &str = r#"<?xml version="1.0" encoding="UTF-8"?>
<oval_definitions><definitions>
<definition class="vulnerability" id="oval:com.redhat.cve:def:1" version="1"><metadata>
 <title>lame: x (low)</title>
 <advisory><severity>Low</severity>
  <cve href="https://access.redhat.com/security/cve/CVE-2015-9099">CVE-2015-9099</cve>
  <affected><resolution state="Will not fix"><component>lame</component><component>lame-libs</component></resolution></affected>
 </advisory></metadata></definition>
<definition class="vulnerability" id="oval:com.redhat.cve:def:2" version="1"><metadata>
 <advisory><severity>Important</severity>
  <cve>CVE-2024-0001</cve>
  <affected><resolution state="Affected"><component>openssl</component></resolution>
            <resolution state="Under investigation"><component>nginx</component></resolution></affected>
 </advisory></metadata></definition>
<definition class="patch" id="oval:com.redhat.rhsa:def:3" version="1"><metadata>
 <advisory><severity>Critical</severity><cve>CVE-2024-9999</cve>
  <affected><resolution state="Affected"><component>glibc</component></resolution></affected>
 </advisory></metadata></definition>
</definitions></oval_definitions>"#;

    #[test]
    fn unfixed_cves_are_read_by_component() {
        let index = UnpatchedIndex::parse_xml(XML.as_bytes()).unwrap();
        let lame: Vec<_> = index.for_component("lame-libs").collect();
        assert_eq!(lame.len(), 1);
        assert_eq!(lame[0].cve, "CVE-2015-9099");
        assert_eq!(lame[0].state, State::WillNotFix);
        assert_eq!(lame[0].severity, Severity::Low);
        let ssl: Vec<_> = index.for_component("openssl").collect();
        assert_eq!(
            (ssl[0].state, ssl[0].severity),
            (State::Affected, Severity::High)
        );
        assert_eq!(index.len(), 3);
    }

    #[test]
    fn under_investigation_and_non_vulnerability_definitions_are_not_kept() {
        let index = UnpatchedIndex::parse_xml(XML.as_bytes()).unwrap();
        assert_eq!(index.for_component("nginx").count(), 0);
        assert_eq!(index.for_component("glibc").count(), 0);
    }

    #[test]
    fn a_patch_definition_names_the_fixed_builds() {
        let patch = r#"<definition class="patch" id="oval:com.redhat.rhsa:def:4"><metadata>
 <advisory><severity>Moderate</severity>
  <cve impact="important">CVE-2023-5363</cve><cve>CVE-2024-0727</cve></advisory></metadata>
 <criteria operator="OR"><criteria operator="AND">
  <criterion comment="openssl-libs is earlier than 1:3.0.7-25.el9_3" test_ref="t1"/>
  <criterion comment="openssl-libs is signed with Red Hat redhatrelease2 key" test_ref="t2"/>
 </criteria></criteria></definition>
</definitions>"#;
        // Beside the unfixed CVEs: a file with none of those is refused.
        let xml = XML.replace("</definitions>", patch);
        let index = UnpatchedIndex::parse_xml(xml.as_bytes()).unwrap();
        let found: Vec<_> = index.fixes().for_package("openssl-libs").collect();
        let build = "1:3.0.7-25.el9_3";
        assert_eq!(
            found,
            [
                ("CVE-2024-0727", build, Severity::Medium),
                ("CVE-2023-5363", build, Severity::High),
            ]
        );
        assert_eq!(index.len(), 3);
        let back = UnpatchedIndex::from_reduced(&index.to_reduced()).unwrap();
        assert_eq!(back.fixes(), index.fixes());
    }

    #[test]
    fn the_reduced_form_round_trips() {
        let index = UnpatchedIndex::parse_xml(XML.as_bytes()).unwrap();
        let back = UnpatchedIndex::from_reduced(&index.to_reduced()).unwrap();
        assert_eq!(index, back);
        assert!(UnpatchedIndex::from_reduced(b"CVE-2024-0001\tAffected\n").is_err());
        assert!(UnpatchedIndex::from_reduced(b"not-a-cve\tAffected\tLow\ta\n").is_err());
        assert!(UnpatchedIndex::from_reduced(b"CVE-2024-0001\tNope\tLow\ta\n").is_err());
    }

    #[test]
    fn a_module_build_belongs_to_the_streams_its_criteria_require() {
        let index = UnpatchedIndex::parse_bz2(include_bytes!(
            "../../../tests/fixtures/redhat-oval/modules.oval.xml.bz2"
        ))
        .unwrap();
        let builds = index.module_builds().unwrap();
        let version = |release: &str| format!("1:1.22.1-9.module+el9.4.0+{release}");
        // Any package of the build, whatever its version.
        assert!(builds.built_for(&version("200+bbbbbbbb"), "nginx:1.22"));
        assert!(builds.built_for(&version("200+bbbbbbbb.1"), "nginx:1.22"));
        assert!(builds.built_for(&version("200+bbbbbbbb"), "nginx-devel:1.22"));
        assert!(!builds.built_for(&version("200+bbbbbbbb"), "nginx:1.24"));
        assert!(!builds.built_for(&version("300+cccccccc"), "nginx:1.22"));
        // Not listed, and not a module build.
        assert!(!builds.built_for(&version("999+bbbbbbbb"), "nginx:1.22"));
        assert!(!builds.built_for("1:1.22.1-9.el9", "nginx:1.22"));
        let back = UnpatchedIndex::from_reduced(&index.to_reduced()).unwrap();
        assert_eq!(index, back);
        assert!(UnpatchedIndex::from_reduced(b"module\t200+bb\n").is_err());
        assert!(UnpatchedIndex::from_reduced(b"module\t200+bb\tnginx\n").is_err());
    }

    #[test]
    fn an_index_that_names_no_module_build_says_so() {
        // So does the reduced form written before module builds were kept.
        let index = UnpatchedIndex::parse_xml(XML.as_bytes()).unwrap();
        assert!(index.module_builds().is_none());
    }

    #[test]
    fn a_build_outside_a_module_criterion_gets_no_stream() {
        let xml = XML.replace(
            "</definitions>",
            r#"<definition class="patch"><criteria operator="OR">
 <criteria operator="AND"><criterion comment="Module a:1 is enabled"/></criteria>
 <criteria operator="AND"><criterion comment="a is earlier than 0:1-1.module+el9.0.0+1+aa"/></criteria>
 <criteria operator="OR"><criterion comment="Module b:1 is enabled"/>
  <criterion comment="b is earlier than 0:1-1.module+el9.0.0+2+bb"/></criteria>
</criteria></definition></definitions>"#,
        );
        let index = UnpatchedIndex::parse_xml(xml.as_bytes()).unwrap();
        assert!(index.module_builds().is_none(), "{:?}", index.builds);
    }

    /// One `<criteria>` with the given criterion comments.
    fn criteria_of(comments: impl Iterator<Item = String>) -> String {
        let criteria = comments
            .map(|c| format!(r#"<criterion comment="{c}"/>"#))
            .collect::<Vec<_>>()
            .concat();
        XML.replace(
            "</definitions>",
            &format!(
                r#"<definition class="patch"><criteria operator="AND">{criteria}</criteria></definition></definitions>"#
            ),
        )
    }

    #[test]
    fn a_hostile_file_cannot_multiply_the_work_on_module_builds() {
        let module = |i: usize| format!("Module a:{i} is enabled");
        let build = |i: usize| format!("a is earlier than 0:1-1.module+el9.0.0+{i}+aa");
        // A module required over and over is one module.
        let repeated = criteria_of((0..1000).map(|_| module(1)).chain([build(1)]));
        let index = UnpatchedIndex::parse_xml(repeated.as_bytes()).unwrap();
        assert_eq!(index.builds.0["1+aa"].len(), 1);
        let mut read = Criteria::default();
        for _ in 0..3 {
            read.read(&BytesStart::from_content(
                r#"criterion comment="Module a:1 is enabled""#,
                9,
            ))
            .unwrap();
        }
        assert_eq!(read.modules.len(), 1);
        // Real files require one module and name a handful of builds under it.
        for hostile in [
            criteria_of((0..100).map(module)),
            criteria_of((0..10_000).map(build)),
        ] {
            assert!(matches!(
                UnpatchedIndex::parse_xml(hostile.as_bytes()),
                Err(OvalError::Bomb)
            ));
        }
        // So do builds handed up to an outer element, where they pile up.
        let handed_up = XML.replace(
            "</definitions>",
            &format!(
                r#"<definition class="patch"><criteria>{}</criteria></definition></definitions>"#,
                (0..10_000)
                    .map(|i| format!(
                        r#"<criteria><criterion comment="{}"/></criteria>"#,
                        build(i)
                    ))
                    .collect::<Vec<_>>()
                    .concat()
            ),
        );
        assert!(matches!(
            UnpatchedIndex::parse_xml(handed_up.as_bytes()),
            Err(OvalError::Bomb)
        ));
    }

    #[test]
    fn saying_a_module_build_again_still_counts_toward_the_limit() {
        let closed = || Criteria {
            modules: ["a:1".to_owned()].into_iter().collect(),
            builds: BTreeSet::from(["1+aa".to_owned()]),
            ..Criteria::default()
        };
        let mut index = UnpatchedIndex::default();
        assert_eq!(index.add_builds(closed(), None, 0).unwrap(), 1);
        assert!(matches!(
            index.add_builds(closed(), None, MAX_ENTRIES),
            Err(OvalError::Bomb)
        ));
    }

    #[test]
    fn resolutions_without_a_component_count_toward_the_limit() {
        // Every CVE of a definition is paired with every resolution, so 100 KB
        // of XML names two million rows with no component to count.
        let cves: String = (0..2001)
            .map(|i| format!("<cve>CVE-2099-{i:06}</cve>"))
            .collect::<Vec<_>>()
            .concat();
        let resolutions = r#"<resolution state="Affected"/>"#.to_owned()
            + &r#"<resolution state="Affected"></resolution>"#.repeat(1000);
        let hostile = XML.replace(
            "</definitions>",
            &format!(
                r#"<definition class="vulnerability"><metadata><advisory>{cves}<affected>{resolutions}</affected></advisory></metadata></definition></definitions>"#
            ),
        );
        assert!(hostile.len() < 200_000);
        let read = UnpatchedIndex::parse_xml(hostile.as_bytes());
        assert!(
            matches!(read, Err(OvalError::Bomb)),
            "{:?} rows kept",
            read.map(|index| index.rows.len())
        );
    }

    #[test]
    fn a_file_with_no_unfixed_cve_is_refused() {
        let xml = "<oval_definitions><definitions/></oval_definitions>";
        assert!(matches!(
            UnpatchedIndex::parse_xml(xml.as_bytes()),
            Err(OvalError::Invalid(_))
        ));
    }

    #[test]
    fn nesting_beyond_the_limit_is_refused() {
        let deep = "<a>".repeat(MAX_DEPTH + 2);
        assert!(matches!(
            UnpatchedIndex::parse_xml(deep.as_bytes()),
            Err(OvalError::Bomb)
        ));
    }

    #[test]
    fn a_compressed_file_is_streamed_through() {
        // XML above compressed with `bzip2 -9`.
        let bz2 = include_bytes!("../../../tests/fixtures/redhat-oval/small.oval.xml.bz2");
        let index = UnpatchedIndex::parse_bz2(bz2).unwrap();
        assert_eq!(index.len(), 3);
        assert!(UnpatchedIndex::parse_bz2(b"not bzip2").is_err());
    }
}
