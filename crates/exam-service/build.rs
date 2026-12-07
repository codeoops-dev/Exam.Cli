//! Build script embedding immutable build identity metadata into `exam-service`.

fn main() {
    println!("cargo:rerun-if-env-changed=EXAM_OFFICIAL_BUILD_ID");

    let build_id = std::env::var("EXAM_OFFICIAL_BUILD_ID")
        .ok()
        .filter(|v| !v.trim().is_empty())
        .unwrap_or_else(|| "UNOFFICIAL-DEV-BUILD".to_string());

    let profile = std::env::var("PROFILE").unwrap_or_else(|_| "unknown".to_string());
    let target = std::env::var("TARGET").unwrap_or_else(|_| "unknown".to_string());

    println!("cargo:rustc-env=EXAM_BUILD_ID={build_id}");
    println!("cargo:rustc-env=EXAM_BUILD_PROFILE={profile}");
    println!("cargo:rustc-env=EXAM_TARGET_TRIPLE={target}");
}
