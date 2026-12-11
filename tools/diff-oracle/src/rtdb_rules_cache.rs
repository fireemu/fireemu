use fireemu_core_types::hash::{sha256, Sha256};
use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};

pub(super) fn reference_answers(
    cases: &[Vec<u8>],
    compute: impl FnOnce() -> (Vec<String>, bool),
) -> Vec<String> {
    let Some(dir) = std::env::var_os("FEMU_RTDB_RULES_CACHE_DIR").filter(|dir| !dir.is_empty())
    else {
        return compute().0;
    };
    let Ok(executable) = std::env::current_exe().and_then(fs::read) else {
        return compute().0;
    };
    run(Some(Path::new(&dir)), &sha256(&executable), cases, compute)
}

fn run(
    dir: Option<&Path>,
    executable: &[u8; 32],
    cases: &[Vec<u8>],
    compute: impl FnOnce() -> (Vec<String>, bool),
) -> Vec<String> {
    let Some(dir) = dir else { return compute().0 };
    let key = cache_key(executable, cases);
    let path = cache_path(dir, &key);
    if let Some(answers) = read(&path, &key, cases.len()) {
        eprintln!(
            "[diff-rtdb-rules] reused {} reference answers",
            answers.len()
        );
        return answers;
    }
    let (answers, reusable) = compute();
    if reusable && answers.len() == cases.len() {
        if let Err(error) = save(&path, &key, &answers) {
            eprintln!("[diff-rtdb-rules] could not save reference answers: {error}");
        }
    }
    answers
}

fn cache_key(executable: &[u8; 32], cases: &[Vec<u8>]) -> [u8; 32] {
    let mut digest = Sha256::new();
    digest.update(b"fireemu-rtdb-rules-answers-v1");
    digest.update(executable);
    for case in cases {
        digest.update(&(case.len() as u64).to_be_bytes());
        digest.update(case);
    }
    digest.finalize()
}

fn cache_path(dir: &Path, key: &[u8; 32]) -> PathBuf {
    dir.join(format!("{}.answers", crate::to_hex(key)))
}

fn temporary_path(path: &Path) -> PathBuf {
    path.with_extension(format!("{}.tmp", std::process::id()))
}

fn checksum(key: &[u8; 32], bytes: &[u8]) -> [u8; 32] {
    let mut digest = Sha256::new();
    digest.update(key);
    digest.update(bytes);
    digest.finalize()
}

fn read(path: &Path, key: &[u8; 32], count: usize) -> Option<Vec<String>> {
    let entry = fs::read(path).ok()?;
    let (digest, payload) = entry.split_at_checked(32)?;
    if digest != checksum(key, payload) {
        return None;
    }
    let answers: Vec<String> = serde_json::from_slice(payload).ok()?;
    (answers.len() == count).then_some(answers)
}

fn save(path: &Path, key: &[u8; 32], answers: &[String]) -> io::Result<()> {
    let payload = serde_json::to_vec(answers)?;
    fs::create_dir_all(path.parent().expect("cache path includes its directory"))?;
    let temporary = temporary_path(path);
    let mut file = fs::File::create_new(&temporary)?;
    let written = file
        .write_all(&checksum(key, &payload))
        .and_then(|()| file.write_all(&payload));
    drop(file);
    let result = written.and_then(|()| fs::rename(&temporary, path));
    if result.is_err() {
        let _ = fs::remove_file(temporary);
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{cell::Cell, fs, path::PathBuf};

    const ROWS: &str = include_str!("../../../verification/pict/rtdb-rules-reference-cache.tsv");

    struct Scratch(PathBuf);

    impl Scratch {
        fn new() -> Self {
            let path = std::env::temp_dir().join(format!(
                "femu-rules-cache-{}-{}",
                std::process::id(),
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap()
                    .as_nanos()
            ));
            fs::create_dir(&path).unwrap();
            Self(path)
        }
    }

    impl Drop for Scratch {
        fn drop(&mut self) {
            fs::remove_dir_all(&self.0).unwrap();
        }
    }

    #[test]
    fn reference_cache_covers_pict_rows() {
        let mut rows = ROWS.lines();
        assert_eq!(
            rows.next().unwrap(),
            "Selection\tIdentity\tEntry\tSave\tReference"
        );
        for row in rows {
            let columns: Vec<_> = row.split('\t').collect();
            let [selection, identity, entry, save, reference] = columns.as_slice() else {
                panic!("invalid PICT row: {row}");
            };
            let dir = Scratch::new();
            let seed_cases = vec![b"a".to_vec(), b"ab".to_vec()];
            let cases = match *identity {
                "input_order" => seed_cases.iter().cloned().rev().collect(),
                "input_framing" => vec![b"aa".to_vec(), b"b".to_vec()],
                "match" | "executable" => seed_cases.clone(),
                _ => panic!("invalid identity: {identity}"),
            };
            let executable = [u8::from(*identity == "executable"); 32];
            let old_key = cache_key(&[0; 32], &seed_cases);
            let key = cache_key(&executable, &cases);
            let old_path = cache_path(&dir.0, &old_key);
            let path = cache_path(&dir.0, &key);
            let answers = vec!["ok".to_owned(), "err\t61\t62".to_owned()];
            let writes = Cell::new(0);
            if *entry != "absent" {
                run(Some(&dir.0), &[0; 32], &seed_cases, || {
                    (answers.clone(), true)
                });
                assert!(old_path.is_file(), "{row}");
            }
            if *entry == "corrupt" {
                let mut bytes = fs::read(&old_path).unwrap();
                // Change a string value without breaking the JSON or its answer count.
                let position = bytes[32..]
                    .windows(2)
                    .position(|pair| pair == b"ok")
                    .unwrap()
                    + 32;
                bytes[position] = b'x';
                fs::write(&old_path, bytes).unwrap();
            }
            if *save == "blocked" {
                fs::write(temporary_path(&path), b"other writer").unwrap();
            }
            let actual = run(
                (*selection == "enabled").then_some(dir.0.as_path()),
                &executable,
                &cases,
                || {
                    writes.set(writes.get() + 1);
                    (answers.clone(), *reference == "stable")
                },
            );
            assert_eq!(actual, answers, "{row}");
            let hit = *selection == "enabled" && *identity == "match" && *entry == "valid";
            assert_eq!(writes.get(), usize::from(!hit), "{row}");
            if *selection == "enabled" && *save == "writable" && (hit || *reference == "stable") {
                let warm = run(Some(&dir.0), &executable, &cases, || {
                    panic!("saved result missed: {row}")
                });
                assert_eq!(warm, answers, "{row}");
            }
            if !hit && *reference == "transient" && (*entry == "absent" || *identity != "match") {
                assert!(!path.exists(), "transient reference was persisted: {row}");
            }
            if *save == "blocked" {
                assert_eq!(
                    fs::read(temporary_path(&path)).unwrap(),
                    b"other writer",
                    "{row}"
                );
            }
        }
    }

    #[test]
    fn answers_copied_to_a_different_key_are_recomputed() {
        let dir = Scratch::new();
        let cases = vec![b"rules".to_vec()];
        let old_executable = [0; 32];
        let current_executable = [1; 32];
        let previous = cache_path(&dir.0, &cache_key(&old_executable, &cases));
        let current = cache_path(&dir.0, &cache_key(&current_executable, &cases));
        run(Some(&dir.0), &old_executable, &cases, || {
            (vec!["ok".to_owned()], true)
        });
        fs::copy(previous, current).unwrap();

        let fresh = || (vec!["err\t61\t62".to_owned()], true);
        let compared = run(Some(&dir.0), &current_executable, &cases, fresh);
        assert_eq!(compared, ["err\t61\t62"]);
        let reused = run(Some(&dir.0), &current_executable, &cases, || {
            panic!("the new reference response should be cached")
        });
        assert_eq!(reused, compared);
    }

    #[test]
    fn cache_directory_read_and_rename_failure_keeps_fresh_result() {
        let dir = Scratch::new();
        let cases = vec![b"one".to_vec()];
        let key = cache_key(&[0; 32], &cases);
        let path = cache_path(&dir.0, &key);
        fs::create_dir(&path).unwrap();
        assert_eq!(
            run(Some(&dir.0), &[0; 32], &cases, || (
                vec!["ok".to_owned()],
                true
            )),
            ["ok"]
        );
        assert!(path.is_dir());
        assert!(!temporary_path(&path).exists());
    }
}
