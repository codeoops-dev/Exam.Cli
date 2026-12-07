//! Language-agnostic exam definition authoring, built-in starter templates, and
//! offline dependency hashing.

use std::fs;
use std::path::Path;

use chrono::{DateTime, Utc};
use exam_domain::{ExamDependency, ExamLanguage};
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::crypto::sha256_hex;

/// Maximum permitted exam duration (24 hours), matching `exam-domain`.
const MAX_DURATION_SECS: u64 = 24 * 60 * 60;

/// Errors returned while creating or loading exam definitions.
#[derive(Debug, Error)]
pub enum ExamError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),

    #[error("invalid exam configuration: {0}")]
    InvalidConfig(String),
}

/// Serializable exam definition written by `exam-admin create-exam` and consumed by
/// `exam-admin issue-token`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExamDefinition {
    pub exam_id: String,
    pub title: String,
    pub language: ExamLanguage,
    pub duration_secs: u64,
    pub source_filename: String,
    pub prompt_filename: String,
    pub prompt_markdown: String,
    pub starter_code: String,
    pub dependencies: Vec<ExamDependency>,
    pub packaging_order: Vec<String>,
    pub scheduled_start: Option<DateTime<Utc>>,
    pub scheduled_end: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
}

/// Input parameters for constructing an [`ExamDefinition`].
#[derive(Debug, Clone)]
pub struct CreateExamParams {
    pub exam_id: String,
    pub title: String,
    pub language: ExamLanguage,
    pub duration_secs: u64,
    pub source_filename: Option<String>,
    pub prompt_filename: Option<String>,
    pub prompt_text: Option<String>,
    pub starter_file: Option<std::path::PathBuf>,
    pub deps_dir: Option<std::path::PathBuf>,
    pub scheduled_start: Option<DateTime<Utc>>,
    pub scheduled_end: Option<DateTime<Utc>>,
}

/// Parses a CLI language flag (`python|csharp|cpp|java|js|ts|rust|go|custom` or `custom:<name>`).
pub fn parse_language(raw: &str) -> Result<ExamLanguage, ExamError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(ExamError::InvalidConfig(
            "language must not be empty".to_string(),
        ));
    }

    let lower = trimmed.to_ascii_lowercase();
    let lang = match lower.as_str() {
        "python" | "py" => ExamLanguage::Python,
        "csharp" | "c#" | "cs" => ExamLanguage::CSharp,
        "cpp" | "c++" | "cxx" => ExamLanguage::Cpp,
        "java" => ExamLanguage::Java,
        "js" | "javascript" => ExamLanguage::JavaScript,
        "ts" | "typescript" => ExamLanguage::TypeScript,
        "rust" | "rs" => ExamLanguage::Rust,
        "go" | "golang" => ExamLanguage::Go,
        "custom" => ExamLanguage::Custom("custom".to_string()),
        _ if lower.starts_with("custom:") => {
            let custom_name = trimmed[7..].trim();
            if custom_name.is_empty() {
                return Err(ExamError::InvalidConfig(
                    "custom language name after 'custom:' must not be empty".to_string(),
                ));
            }
            ExamLanguage::Custom(custom_name.to_string())
        }
        _ => {
            return Err(ExamError::InvalidConfig(format!(
                "unsupported language '{trimmed}'; expected one of: python, csharp, cpp, java, js, ts, rust, go, custom"
            )));
        }
    };

    Ok(lang)
}

/// Returns a clean built-in starter code template for the given language.
pub fn default_starter_template(language: &ExamLanguage, exam_id: &str, title: &str) -> String {
    match language {
        ExamLanguage::Python => format!(
            "\"\"\"Exam: {title} ({exam_id})\n\nImplement your solution below.\n\"\"\"\n\n\ndef solve() -> None:\n    pass\n\n\nif __name__ == \"__main__\":\n    solve()\n"
        ),
        ExamLanguage::CSharp => format!(
            "// Exam: {title} ({exam_id})\nusing System;\n\npublic static class Exam\n{{\n    public static void Main(string[] args)\n    {{\n        // Implement your solution here.\n    }}\n}}\n"
        ),
        ExamLanguage::Cpp => format!(
            "// Exam: {title} ({exam_id})\n#include <iostream>\n\nint main() {{\n    // Implement your solution here.\n    return 0;\n}}\n"
        ),
        ExamLanguage::Java => format!(
            "// Exam: {title} ({exam_id})\npublic class Main {{\n    public static void main(String[] args) {{\n        // Implement your solution here.\n    }}\n}}\n"
        ),
        ExamLanguage::JavaScript => format!(
            "// Exam: {title} ({exam_id})\n\"use strict\";\n\nfunction solve() {{\n    // Implement your solution here.\n}}\n\nsolve();\n"
        ),
        ExamLanguage::TypeScript => format!(
            "// Exam: {title} ({exam_id})\nexport function solve(): void {{\n    // Implement your solution here.\n}}\n\nsolve();\n"
        ),
        ExamLanguage::Rust => format!(
            "// Exam: {title} ({exam_id})\nfn main() {{\n    // Implement your solution here.\n}}\n"
        ),
        ExamLanguage::Go => format!(
            "// Exam: {title} ({exam_id})\npackage main\n\nfunc main() {{\n\t// Implement your solution here.\n}}\n"
        ),
        ExamLanguage::Custom(name) => format!(
            "# Exam: {title} ({exam_id})\n# Language: {name}\n# Implement your solution below.\n"
        ),
    }
}

/// Returns a default Markdown prompt when `--prompt-text` is not provided.
pub fn default_prompt_markdown(
    exam_id: &str,
    title: &str,
    language: &ExamLanguage,
    duration_secs: u64,
    source_filename: &str,
) -> String {
    let mins = duration_secs / 60;
    format!(
        "# {title}\n\n- **Exam ID:** `{exam_id}`\n- **Language:** `{language}`\n- **Duration:** {duration_secs} seconds ({mins} minutes)\n- **Solution File:** `{source_filename}`\n\n## Instructions\n\n1. Write your solution in `{source_filename}`.\n2. Do not attempt to bypass lockdown or terminate the exam service.\n3. Run `exam-cli submit` before time expires, or let auto-submit seal your workspace.\n"
    )
}

fn validate_safe_identifier(value: &str, field: &str) -> Result<(), ExamError> {
    if value.trim().is_empty()
        || value
            .chars()
            .any(|c| c.is_whitespace() || c.is_control() || matches!(c, '/' | '\\'))
    {
        return Err(ExamError::InvalidConfig(format!(
            "{field} must be non-empty and contain no whitespace, control, or path separator characters"
        )));
    }
    Ok(())
}

fn validate_safe_filename(value: &str, field: &str) -> Result<(), ExamError> {
    if value.trim().is_empty()
        || value.contains("..")
        || value
            .chars()
            .any(|c| c.is_control() || matches!(c, '/' | '\\'))
    {
        return Err(ExamError::InvalidConfig(format!(
            "{field} must be a non-empty relative filename without path separators or '..'"
        )));
    }
    Ok(())
}

/// Recursively collects regular files in `deps_dir` and computes their SHA-256 hashes.
fn collect_dependencies(deps_dir: &Path) -> Result<Vec<ExamDependency>, ExamError> {
    if !deps_dir.is_dir() {
        return Err(ExamError::InvalidConfig(format!(
            "deps directory does not exist or is not a directory: {}",
            deps_dir.display()
        )));
    }

    let canonical_root = fs::canonicalize(deps_dir)?;
    let mut collected: Vec<ExamDependency> = Vec::new();
    walk_deps(&canonical_root, &canonical_root, &mut collected)?;
    collected.sort_by(|a, b| a.relative_path.cmp(&b.relative_path));
    Ok(collected)
}

fn walk_deps(
    root: &Path,
    current: &Path,
    out: &mut Vec<ExamDependency>,
) -> Result<(), ExamError> {
    for entry_res in fs::read_dir(current)? {
        let entry = entry_res?;
        let path = entry.path();
        let file_type = entry.file_type()?;
        if file_type.is_symlink() {
            continue;
        }
        if file_type.is_dir() {
            walk_deps(root, &path, out)?;
        } else if file_type.is_file() {
            let rel = path
                .strip_prefix(root)
                .unwrap_or(&path)
                .to_string_lossy()
                .replace('\\', "/");
            let name = path
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_else(|| rel.clone());
            let bytes = fs::read(&path)?;
            let digest = sha256_hex(&bytes);
            out.push(ExamDependency {
                name,
                relative_path: format!("deps/{rel}"),
                sha256: Some(digest),
            });
        }
    }
    Ok(())
}

/// Builds a validated [`ExamDefinition`] from the given parameters.
pub fn create_exam(params: CreateExamParams, now: DateTime<Utc>) -> Result<ExamDefinition, ExamError> {
    validate_safe_identifier(&params.exam_id, "exam_id")?;
    if params.title.trim().is_empty() {
        return Err(ExamError::InvalidConfig(
            "title must not be empty".to_string(),
        ));
    }
    if params.duration_secs == 0 || params.duration_secs > MAX_DURATION_SECS {
        return Err(ExamError::InvalidConfig(format!(
            "duration must be between 1 and {MAX_DURATION_SECS} seconds, got {}",
            params.duration_secs
        )));
    }
    if let (Some(start), Some(end)) = (params.scheduled_start, params.scheduled_end) {
        if end <= start {
            return Err(ExamError::InvalidConfig(
                "scheduled_end must be strictly after scheduled_start".to_string(),
            ));
        }
    }

    let source_filename = params
        .source_filename
        .unwrap_or_else(|| params.language.default_source_filename().to_string());
    let prompt_filename = params
        .prompt_filename
        .unwrap_or_else(|| "QUESTIONS.md".to_string());

    validate_safe_filename(&source_filename, "source_filename")?;
    validate_safe_filename(&prompt_filename, "prompt_filename")?;

    let starter_code = match params.starter_file {
        Some(path) => fs::read_to_string(&path)?,
        None => default_starter_template(&params.language, &params.exam_id, &params.title),
    };

    let prompt_markdown = params.prompt_text.unwrap_or_else(|| {
        default_prompt_markdown(
            &params.exam_id,
            &params.title,
            &params.language,
            params.duration_secs,
            &source_filename,
        )
    });

    let dependencies = match params.deps_dir {
        Some(dir) => collect_dependencies(&dir)?,
        None => Vec::new(),
    };

    let mut packaging_order = vec![source_filename.clone()];
    if prompt_filename != source_filename {
        packaging_order.push(prompt_filename.clone());
    }
    for dep in &dependencies {
        if !packaging_order.contains(&dep.relative_path) {
            packaging_order.push(dep.relative_path.clone());
        }
    }

    Ok(ExamDefinition {
        exam_id: params.exam_id,
        title: params.title,
        language: params.language,
        duration_secs: params.duration_secs,
        source_filename,
        prompt_filename,
        prompt_markdown,
        starter_code,
        dependencies,
        packaging_order,
        scheduled_start: params.scheduled_start,
        scheduled_end: params.scheduled_end,
        created_at: now,
    })
}

/// Saves an [`ExamDefinition`] as pretty-printed JSON to `path`.
pub fn save_exam_definition(path: &Path, exam: &ExamDefinition) -> Result<(), ExamError> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }
    let json = serde_json::to_string_pretty(exam)?;
    fs::write(path, format!("{json}\n"))?;
    Ok(())
}

/// Loads an [`ExamDefinition`] from JSON file at `path`.
pub fn load_exam_definition(path: &Path) -> Result<ExamDefinition, ExamError> {
    let bytes = fs::read(path)?;
    let exam: ExamDefinition = serde_json::from_slice(&bytes)?;
    Ok(exam)
}
